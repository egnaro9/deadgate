"""SARIF 2.1.0 output for deadgate.

The SARIF report carries exactly the findings the text report prints. Findings that text
mode leaves out (D1 and D5 without branch-protection evidence that the job is a required
check) are not results here either; they are counted in the run's property bag, the same
way the text summary counts them.

Rule descriptions are taken from the detectors' own docstrings, so this file makes no claim
about a detector that the detector does not make about itself.
"""
from __future__ import annotations

import inspect
import json
import pathlib
import re

import yaml

from .detectors import active_detectors

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/egnaro9/deadgate"
HELP_URI = "https://github.com/egnaro9/deadgate#what-it-detects"


def tool_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version
        try:
            return version("deadgate")
        except PackageNotFoundError:
            pass
    except ImportError:  # pragma: no cover
        pass
    # Running from a source tree that was never installed: read pyproject.toml rather than
    # invent a number.
    pp = pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml"
    try:
        m = re.search(r'^version\s*=\s*"([^"]+)"', pp.read_text(), re.M)
    except OSError:
        m = None
    return m.group(1) if m else "unknown"


def _paragraphs(doc: str) -> list[str]:
    doc = inspect.cleandoc(doc or "")
    return [" ".join(p.split()) for p in re.split(r"\n\s*\n", doc) if p.strip()]


def detector_rules() -> list[dict]:
    """One reportingDescriptor per active detector, described by its own docstring."""
    rules = []
    for fn in active_detectors():
        m = re.match(r"d(\d+)_", fn.__name__)
        if not m:
            continue
        paras = _paragraphs(fn.__doc__ or "")
        rule = {"id": f"D{m.group(1)}", "name": fn.__name__, "helpUri": HELP_URI,
                "defaultConfiguration": {"level": "warning"}}
        if paras:
            rule["shortDescription"] = {"text": paras[0]}
            rule["fullDescription"] = {"text": " ".join(paras)}
        rules.append(rule)
    return rules


def job_key_line(text: str, job: str) -> int:
    """1-based line of `jobs.<job>:` in the workflow text, or 1 if it cannot be found."""
    try:
        node = yaml.compose(text)
    except yaml.YAMLError:
        return 1
    if not isinstance(node, yaml.MappingNode):
        return 1
    for k, v in node.value:
        if getattr(k, "value", None) == "jobs" and isinstance(v, yaml.MappingNode):
            for jk, _ in v.value:
                if str(getattr(jk, "value", "")) == str(job):
                    return jk.start_mark.line + 1
    return 1


def _message(x, why: str) -> str:
    parts = [f"{x.title}.", x.detail]
    if why:
        parts.append(f"Branch protection: {why}.")
    if x.repro:
        parts.append(f"Repro: {x.repro}")
    return " ".join(p for p in parts if p)


def build(root: pathlib.Path, findings, texts: dict, suppressed: dict,
          error: str | None = None) -> dict:
    """The SARIF log for one run.

    `findings` is the list of (path, Finding, why) the text report would print, `texts`
    maps str(path) to the file's text for line lookup, `suppressed` is the per-detector
    count of findings not reported, and `error` is set when the run exits 2.
    """
    rules = detector_rules()
    index = {r["id"]: i for i, r in enumerate(rules)}
    for _, x, _ in findings:
        if x.detector not in index:  # defensive: a detector the rule table does not know
            index[x.detector] = len(rules)
            rules.append({"id": x.detector, "defaultConfiguration": {"level": "warning"}})

    results = []
    for f, x, why in findings:
        f = pathlib.Path(f)
        rel = f.relative_to(root) if f.is_relative_to(root) else f
        line = getattr(x, "line", None) or job_key_line(texts.get(str(f), ""), x.job)
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": rel.as_posix(), "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": int(line)},
            },
            "logicalLocations": [{"name": str(x.job), "fullyQualifiedName": f"jobs.{x.job}",
                                  "kind": "object"}],
        }
        props = {"job": str(x.job), "repro": x.repro}
        if why:
            props["branch"] = why
        if x.upstream:
            props["upstream"] = x.upstream
        results.append({
            "ruleId": x.detector,
            "ruleIndex": index[x.detector],
            "level": "warning",
            "message": {"text": _message(x, why)},
            "locations": [loc],
            "properties": props,
        })

    invocation = {"executionSuccessful": error is None}
    if error is not None:
        invocation["toolExecutionNotifications"] = [
            {"level": "error", "message": {"text": error}}]

    run = {
        "tool": {"driver": {"name": "deadgate", "version": tool_version(),
                            "informationUri": INFORMATION_URI, "rules": rules}},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": root.resolve().as_uri() + "/"}},
        "invocations": [invocation],
        "results": results,
    }
    if suppressed:
        run["properties"] = {"notAttributableToRequiredCheck": dict(sorted(suppressed.items()))}
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def dumps(log: dict) -> str:
    return json.dumps(log, indent=2, sort_keys=False) + "\n"
