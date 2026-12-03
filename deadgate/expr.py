"""A small, three-valued evaluator for GitHub Actions `if:` expressions.

Only D5 uses it, and only to ask one question: given that upstream X FAILED, does this
job's `if:` evaluate false? A regex can see that `needs.X.outputs.Y` is read; it cannot see
whether the comparison is `== 'true'` (empty output is false, the job skips) or
`!= 'false'` (empty output is true, the job runs). The direction is the whole finding, so
it is evaluated rather than pattern-matched.

Three-valued on purpose. Anything the workflow file cannot decide (github.event_name,
inputs, other upstreams, matrix values) is UNKNOWN, and UNKNOWN only collapses when the
other operand decides the result anyway: `false && <unknown>` is false, `true || <unknown>`
is true. A caller that needs a definite answer gets None back and must treat it as "do not
report". An expression that does not parse is the same: no answer, no finding.

Semantics follow docs.github.com "Evaluate expressions in workflows and actions":
  - `&&` and `||` return an operand, not a boolean
  - falsy values are false, 0, -0, "", null, NaN
  - string comparison ignores case
  - operands of different types are coerced to numbers: null is 0, booleans are 1/0,
    strings parse as numbers ("" is 0, anything unparseable is NaN)
  - indexing null yields null
"""
from __future__ import annotations

import math
import re


class _Unknown:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()

STATUS_FUNCTIONS = ("always", "success", "failure", "cancelled")

_TOKEN = re.compile(r"""
    \s*(?:
      (?P<str>'(?:[^']|'')*')
    | (?P<num>0x[0-9a-fA-F]+|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
    | (?P<op>&&|\|\||==|!=|<=|>=|<|>|!|\(|\)|\[|\]|,|\.)
    | (?P<id>[A-Za-z_][A-Za-z0-9_\-]*)
    | (?P<star>\*)
    )""", re.X)


class ParseError(ValueError):
    pass


def _tokenize(s: str) -> list[tuple[str, str]]:
    out, i, s = [], 0, s.rstrip()
    while i < len(s):
        m = _TOKEN.match(s, i)
        if not m or m.end() == i:
            raise ParseError(f"cannot tokenize at {s[i:i + 20]!r}")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        i = m.end()
    return out


def strip_wrapper(cond) -> str | None:
    """The bare expression of a job-level `if:`, or None when it is not one expression.

    `${{ a }}` and bare `a` are both one expression. Text with an embedded `${{ }}` that
    does not wrap the whole value is a string template, which GitHub evaluates as a
    non-empty string, so it is not something this module answers.
    """
    if isinstance(cond, bool):
        return "true" if cond else "false"
    if cond is None:
        return None
    s = str(cond).strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", s, re.S)
    if m:
        s = m.group(1).strip()
    if "${{" in s or "}}" in s:
        return None
    return s


# --- parse to a tiny AST ------------------------------------------------------------
# Nodes are tuples: ("lit", v) ("ctx", name) ("prop", obj, key) ("index", obj, expr)
# ("star", obj) ("not", e) ("and", a, b) ("or", a, b) ("cmp", op, a, b) ("call", name, args)

class _Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, val=None):
        if self.i >= len(self.t):
            return None
        k, v = self.t[self.i]
        if val is None or v == val:
            return (k, v)
        return None

    def take(self, val=None):
        tok = self.peek(val)
        if tok is None:
            raise ParseError(f"expected {val!r}")
        self.i += 1
        return tok

    def parse(self):
        e = self.or_()
        if self.i != len(self.t):
            raise ParseError(f"trailing tokens at {self.t[self.i]!r}")
        return e

    def or_(self):
        e = self.and_()
        while self.peek("||"):
            self.take()
            e = ("or", e, self.and_())
        return e

    def and_(self):
        e = self.cmp()
        while self.peek("&&"):
            self.take()
            e = ("and", e, self.cmp())
        return e

    def cmp(self):
        e = self.unary()
        while True:
            tok = self.peek()
            if tok and tok[0] == "op" and tok[1] in ("==", "!=", "<", ">", "<=", ">="):
                self.take()
                e = ("cmp", tok[1], e, self.unary())
            else:
                return e

    def unary(self):
        if self.peek("!"):
            self.take()
            return ("not", self.unary())
        return self.postfix(self.primary())

    def primary(self):
        tok = self.take()
        k, v = tok
        if k == "str":
            return ("lit", v[1:-1].replace("''", "'"))
        if k == "num":
            return ("lit", float(int(v, 16)) if v.lower().startswith("0x") else float(v))
        if k == "op" and v == "(":
            e = self.or_()
            self.take(")")
            return e
        if k == "id":
            low = v.lower()
            if low in ("true", "false"):
                return ("lit", low == "true")
            if low == "null":
                return ("lit", None)
            if self.peek("("):
                self.take()
                args = []
                if not self.peek(")"):
                    args.append(self.or_())
                    while self.peek(","):
                        self.take()
                        args.append(self.or_())
                self.take(")")
                return ("call", low, args)
            return ("ctx", low)
        raise ParseError(f"unexpected {v!r}")

    def postfix(self, e):
        while True:
            if self.peek("."):
                self.take()
                k, v = self.take()
                if k == "star":
                    e = ("star", e)
                elif k == "id":
                    e = ("prop", e, v)
                else:
                    raise ParseError(f"bad property {v!r}")
            elif self.peek("["):
                self.take()
                if self.peek() and self.peek()[0] == "star":
                    self.take()
                    e = ("star", e)
                else:
                    e = ("index", e, self.or_())
                self.take("]")
            else:
                return e


def parse(expr: str):
    return _Parser(_tokenize(expr)).parse()


def calls(node) -> set[str]:
    """Every function name called anywhere in the expression, lower-cased."""
    out: set[str] = set()

    def walk(n):
        if isinstance(n, list):
            for x in n:
                walk(x)
        elif isinstance(n, tuple) and n and isinstance(n[0], str):
            if n[0] == "call":
                out.add(n[1])
            for x in n[1:]:
                walk(x)

    walk(node)
    return out


# --- evaluate ------------------------------------------------------------------------

def truthy(v):
    """True, False, or UNKNOWN."""
    if v is UNKNOWN:
        return UNKNOWN
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, float):
        return not (v == 0 or math.isnan(v))
    if isinstance(v, str):
        return v != ""
    return True     # objects and arrays


def _num(v) -> float:
    if v is None:
        return 0.0
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, float):
        return v
    if isinstance(v, str):
        s = v.strip()
        if s == "":
            return 0.0
        try:
            return float(int(s, 16)) if s.lower().startswith("0x") else float(s)
        except ValueError:
            return math.nan
    return math.nan


def _compare(op: str, a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    if isinstance(a, str) and isinstance(b, str):
        x, y = a.lower(), b.lower()
    elif type(a) is type(b) and isinstance(a, (bool, float)) or (a is None and b is None):
        x, y = a, b
    elif isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        if op == "==":
            return a is b
        if op == "!=":
            return a is not b
        return False
    else:
        x, y = _num(a), _num(b)
        if isinstance(x, float) and math.isnan(x) or isinstance(y, float) and math.isnan(y):
            return op == "!="
    if op == "==":
        return x == y
    if op == "!=":
        return x != y
    if x is None or y is None:
        return False
    try:
        return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
    except TypeError:
        return UNKNOWN


def _get(obj, key):
    if obj is UNKNOWN:
        return UNKNOWN
    if obj is None:
        return None
    if isinstance(obj, dict):
        if isinstance(key, str):
            for k, v in obj.items():
                if k.lower() == key.lower():
                    return v
            return obj.get("*", None)
        return None
    return UNKNOWN


def evaluate(node, contexts: dict, status: dict):
    """Evaluate `node`. `contexts` maps a lower-cased root name to a value (missing roots are
    UNKNOWN); `status` maps a status function name to its boolean result."""
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "ctx":
        return contexts.get(node[1], UNKNOWN)
    if kind == "prop":
        return _get(evaluate(node[1], contexts, status), node[2])
    if kind == "index":
        key = evaluate(node[2], contexts, status)
        if key is UNKNOWN:
            return UNKNOWN
        return _get(evaluate(node[1], contexts, status), key)
    if kind == "star":
        return UNKNOWN
    if kind == "not":
        t = truthy(evaluate(node[1], contexts, status))
        return UNKNOWN if t is UNKNOWN else (not t)
    if kind == "and":
        a = evaluate(node[1], contexts, status)
        ta = truthy(a)
        if ta is False:
            return a
        b = evaluate(node[2], contexts, status)
        if ta is True:
            return b
        return False if truthy(b) is False else UNKNOWN
    if kind == "or":
        a = evaluate(node[1], contexts, status)
        ta = truthy(a)
        if ta is True:
            return a
        b = evaluate(node[2], contexts, status)
        if ta is False:
            return b
        return b if truthy(b) is True else UNKNOWN
    if kind == "cmp":
        return _compare(node[1], evaluate(node[2], contexts, status),
                        evaluate(node[3], contexts, status))
    if kind == "call":
        name, args = node[1], node[2]
        if name in STATUS_FUNCTIONS:
            return status.get(name, UNKNOWN)
        vals = [evaluate(a, contexts, status) for a in args]
        if any(v is UNKNOWN for v in vals):
            return UNKNOWN
        if name in ("contains", "startswith", "endswith") and len(vals) == 2:
            hay, needle = vals
            if isinstance(hay, list):
                return any(_compare("==", x, needle) is True for x in hay) if name == "contains" else UNKNOWN
            if isinstance(hay, (dict,)):
                return UNKNOWN
            h = "" if hay is None else str(hay).lower() if not isinstance(hay, float) else repr(hay)
            n = "" if needle is None else str(needle).lower() if not isinstance(needle, float) else repr(needle)
            return {"contains": n in h, "startswith": h.startswith(n), "endswith": h.endswith(n)}[name]
        return UNKNOWN
    raise ParseError(f"unknown node {kind!r}")
