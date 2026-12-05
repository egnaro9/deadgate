"""Structural detectors for CI checks that cannot fail.

Every detector reports a FINDING only when the defect is STRUCTURAL and decidable from
the workflow file alone. Anything needing branch-protection state or runtime history is
out of scope here and belongs to the API tier.

Design rule taken from gate_mutation_sweep.py: a detector must fire on the planted defect
AND stay quiet on a near miss. A detector that fires on everything gets the whole tool
switched off, which is worse than not shipping it.
"""
from __future__ import annotations

import pathlib
import re
import os
from dataclasses import dataclass

# The DEADGATE_NAIVE experiment flag was removed in 0.1.2. It ran the detectors without the
# suppressions that tracing real repositories forced on them, so the cost of each could be
# measured on one corpus. It stopped doing that: 0.1.2's suppressions (the wildcard and
# whole-context reads, and searching the whole job) live in the shared path rather than behind
# the flag, so both arms reported an identical D1 and the pre-narrowing column silently became
# a copy of the current one. A flag whose name promises an isolation it no longer provides is
# worse than no flag. Version against version on one cache is the comparison that answers
# whether a fix helped, and that is what MEASUREMENT.md now carries.

FILTERS = {"grep", "jq", "head", "tail", "tee", "awk", "sed", "cut", "sort", "uniq", "wc", "tr"}


@dataclass(frozen=True)
class Finding:
    detector: str
    job: str
    title: str
    detail: str
    repro: str
    # There is no severity any more, and this field is kept only so existing callers do
    # not break. Every D3 stratum was censused and the tiers did not rank anything:
    #
    #     HIGH    n= 94   30.9% false  [22.4, 40.8]
    #     LOW     n=415   31.6% false  [27.3, 36.2]   indistinguishable from HIGH
    #     MEDIUM  n=153   55.6% false  [47.6, 63.2]   the only tier that separated, worst
    #
    # HIGH's interval overlaps the merged non-HIGH tier, so the loudest tier was not
    # reliably better than everything else. The one real separation was MEDIUM being
    # WORSE, which came from `_d3_severity` short-circuiting on `_on_pull_request` before
    # it looked at the finding at all: the axis measured the workflow's trigger, not
    # correctness. A severity that hides the better findings behind --all and shouts the
    # worse ones is worse than none.
    severity: str = "FINDING"
    # D5 only. The upstream whose failure skips the job, and the other jobs in the same
    # workflow that would still see that failure. The CLI resolves both against branch
    # protection, because whether a skipped check is a MERGE hole depends on whether
    # something else that is required fails closed on the same upstream.
    upstream: str = ""
    guards: tuple = ()


def _truthy_always(cond) -> bool:
    """Does this if: condition reduce to always()?"""
    if cond is None:
        return False
    s = str(cond).strip()
    s = re.sub(r"^\$\{\{\s*|\s*\}\}$", "", s).strip()
    return s == "always()"


# Conditions that are NOT skip-prone. A job guarded by one of these runs in normal
# operation, so treating it as "might skip" is a false alarm. Found by running against
# promptfoo main.yml, where package-acceptance carries `if: ${{ !cancelled() }}` and
# the corpus had nothing like it.
_NEVER_SKIPS = re.compile(r"^(always\(\)|!\s*cancelled\(\)|success\(\)\s*\|\|\s*failure\(\)|"
                          r"failure\(\)\s*\|\|\s*success\(\))$")


# A job that can NEVER run. All three spellings appear in the corpus:
#   rspack      check-cache   if: ${{ false }}   (a cache check kept but disabled)
#   bootc       test-coreos   if: false          (disabled with a comment explaining why)
#   hyperswitch runner_alpha  if: false          (optional connector tests, off)
# A job that never runs cannot report success on anything, so every finding about it is
# vacuous. Four of the 44 surviving D1 HIGH findings were this. YAML turns a bare `false`
# into a bool and leaves `${{ false }}` a string, so both forms have to be recognised.
_LITERAL_FALSE = re.compile(r"^\s*(?:\$\{\{)?\s*(?:false|0)\s*(?:\}\})?\s*$", re.I)


def _never_runs(cond) -> bool:
    """True when a job's `if:` is a literal false, in any of its spellings."""
    if cond is False:
        return True
    return isinstance(cond, str) and bool(_LITERAL_FALSE.match(cond))


def _skip_prone(cond) -> bool:
    """A job-level if: that can realistically evaluate false and skip the job."""
    if cond is None:
        return False
    s = re.sub(r"^\$\{\{\s*|\s*\}\}$", "", str(cond).strip()).strip()
    return not _NEVER_SKIPS.match(s)


_NEEDS_READ = re.compile(r"needs\.(?:\*|[A-Za-z0-9_\-]+)\.(?:result|outputs)")

# The THIRD spelling, and the one that reads every upstream at once without containing the
# word "result" anywhere: serialise the whole context and inspect it outside the expression.
#
#     env:  NEEDS_JSON: ${{ toJSON(needs) }}
#     run:  echo "$NEEDS_JSON" | jq -r 'to_entries[] | select(.value.result != "success" ...)'
#
# Found on astral-sh/ruff, whose `required-checks-passed` gate is written exactly this way:
# 0.1.1 reported 18 false HIGH against it, 9 D1 and 9 D4, one per job in the gate's needs list.
# Fixing the wildcard form in 0.1.1 and stopping there was the error; the lesson is that a
# gate can consult its upstreams without naming any of them.
_NEEDS_WHOLE_CONTEXT = re.compile(r"to_?json\s*\(\s*needs\s*\)", re.I)


def _job_blob(job) -> str:
    """The WHOLE job serialised, for the question "does this job consult its upstreams?".

    Placement, not spelling, was the fourth false-positive class. A job that calls a reusable
    workflow has `uses:` and no `steps:`, and passes state through JOB-level `with:`:

        update-tracker:
          uses: ./.github/workflows/update_tracking_issue.yml
          if: ${{ always() }}
          needs: [check-sdist]
          with: { job_status: "${{ needs.check-sdist.result }}" }   # <- read, and missed

    The predecessor of this, `_steps_text`, covered step-level `with` and env but not
    the job-level `with` that only exists for reusable calls, so scikit-learn's gate
    read as checking nothing. It was superseded here and is now deleted. Serialising the
    whole job ends the game of enumerating surfaces: after needs.*.result, toJSON(needs) and
    this, the lesson is that the expression can live anywhere the schema allows.
    """
    import json as _json
    if isinstance(job, dict):
        # `name:` (job or step) is a display label and is never evaluated, so a label
        # that merely MENTIONS needs.X.result must not count as reading it.
        job = {k: v for k, v in job.items() if k != "name"}
        if isinstance(job.get("steps"), list):
            job["steps"] = [{k: v for k, v in s.items() if k != "name"} if isinstance(s, dict)
                            else s for s in job["steps"]]
    try:
        return _json.dumps(job, default=str)
    except Exception:
        return str(job)


_NEEDS_NAMED = re.compile(r"needs\.([A-Za-z0-9_\-]+)\.(?:result|outputs)")
_NEEDS_WILDCARD = re.compile(r"needs\.\*\.(?:result|outputs)")


def _reads_any_upstream_state(text: str) -> bool:
    """True when the text consults any upstream's result or outputs, by name, by wildcard, or
    by serialising the whole `needs` context."""
    return bool(_NEEDS_READ.search(text) or _NEEDS_WHOLE_CONTEXT.search(text))


# A job that announces itself as the thing branch protection points at. Narrow on purpose:
# `check` alone is far too broad, and matched `check-changes`, which is change detection.
_GATE_NAME = re.compile(
    r"\b(required|all-?checks?-?pass(?:ed)?|status-?check|merge-?queue|ci-?required|gate)\b|"
    r"-required\b|\brequired-", re.I)


# ---------------------------------------------------------------------------
# Class 7: upstream status read through the GitHub Actions API, not `needs`.
#
# WordPress/gutenberg's *-status-check jobs run
#     node .github/workflows/scripts/ci-status-check.js --ignore '<names>'
# which pages GET /repos/{repo}/actions/runs/{run_id}/jobs and fails if any job
# concluded as anything other than success or skipped. The word `result` never
# appears and `needs` is never consulted, so no pattern over the workflow can
# find it -- the evidence is in a file this tool does not parse. Ten of the 54
# D1 findings in the 179-HIGH corpus were this, all false, all one repository.
#
# The first six classes were "the expression exists and my regex missed it" and
# were fixed by widening a pattern. This one is different in kind: D1's claim
# ("never reads needs.X.result") is UNVERIFIABLE from the workflow alone once a
# step shells out. So the fix narrows the claim instead of widening a pattern.
#
# Narrow on purpose, and the token is what makes it narrow: reading another
# job's conclusion requires credentials. A script invoked WITHOUT a token in
# scope cannot be checking run status, so it is not excused here. Without that
# condition this would demote every job that runs ./build.sh.
_SCRIPT_CALL = re.compile(
    r"(?:^|[|;&]|\b(?:node|python3?|ruby|bash|sh|deno|bun|tsx|pwsh)\s+)"
    r"(\.{0,2}[\w./-]*[\w-]+\.(?:js|mjs|cjs|ts|py|rb|sh|bash|ps1))\b")

# Reading the current run's jobs, or any check/status, from the API.
_API_STATUS_READ = re.compile(
    # `[^\s]` was WRONG here and the control caught it: the real gutenberg script
    # interpolates as `actions/runs/${ GITHUB_RUN_ID }/jobs`, with SPACES inside the
    # braces, so a whitespace-forbidding class could never match the artifact. It
    # matched the string I invented for the smoke test, which is the whole lesson.
    r'actions/runs/[^\n"\'`]{0,160}?/jobs'
    r'|\bgh\s+run\s+view\b'                  # gh run view --json jobs
    r'|listJobsForWorkflowRun|getWorkflowRun'  # octokit
    r'|\bcheck-runs\b'                         # the checks API
    r'|\bcommits/[^\n"\'`]{0,160}?/status\b',  # combined status
    re.I)


def _token_in_scope(job: dict, step: dict) -> bool:
    """Is a GitHub token available to this step?

    JOB-level env, or the step itself naming the token anywhere, since
    `secrets.GITHUB_TOKEN` is reachable by any step that names it.

    `step.get("env")` used to be checked alongside the job's and was REDUNDANT:
    `_job_blob(step)` serialises the step including its env, so everything the step
    branch could match the blob already matched. A mutation that emptied the whole loop
    survived all 221 tests, which is how both halves of that came out: the step branch
    could never contribute, and the JOB branch is load-bearing and had no test. It is
    the `base / rel` lesson a second time, a redundant candidate sitting next to a real
    one and hiding that nothing covered either.
    """
    env = job.get("env")
    if isinstance(env, dict) and any(
            "GITHUB_TOKEN" in str(k).upper() or "GITHUB_TOKEN" in str(v).upper()
            for k, v in env.items()):
        return True
    return "GITHUB_TOKEN" in _job_blob(step).upper()


def _delegated_status_scripts(job: dict) -> list[str]:
    """Script paths this job shells out to with a token in scope.

    These are the steps whose behaviour this tool cannot see. Returning the paths
    rather than a bool lets the caller go and read them when the tree is available.
    """
    out = []
    for step in (job.get("steps") or []):
        if not isinstance(step, dict):
            continue
        run = step.get("run")
        if not isinstance(run, str) or not _token_in_scope(job, step):
            continue
        for m in _SCRIPT_CALL.finditer(run):
            out.append(m.group(1))
    return out


def _script_reads_status(paths: list[str], base: "pathlib.Path | None") -> bool | None:
    """Does one of these scripts read upstream status from the API?

    True  -- read it and it does; the job is a working gate and D1 must stay quiet.
    False -- read them all and none does; the claim stands at full severity.
    None  -- could not read them, so the claim is unverifiable and gets demoted.

    Verifying beats guessing: when the tree is there this turns class 7 from a
    false positive into a correct suppression, with the evidence actually read.
    """
    if base is None or not paths:
        return None
    seen = False
    for rel in paths:
        # One candidate, not two. The first spelling here was
        # `base / rel.lstrip("./")`, which strips a CHARACTER SET and so turned
        # ".github/..." into "github/...". A second `base / rel` candidate masked
        # that, and the mutation reverting removeprefix to lstrip SURVIVED because
        # pathlib already normalises a leading "./" -- the extra candidate could
        # never contribute. Dead code found by its own surviving mutant, again.
        try:
            cand = base / rel
            if cand.is_file():
                seen = True
                if _API_STATUS_READ.search(cand.read_text(errors="replace")):
                    return True
        except OSError:
            continue
    return False if seen else None


def d1_skippable_upstream(jobs: dict, doc: dict | None = None,
                          base: pathlib.Path | None = None) -> list[Finding]:
    """A conditional job that something depends on, where the dependent never checks the result.

    GitHub documents that a skipped job reports Success and does not prevent a merge even
    as a required check, and that a skipped conclusion is treated as success for dependent
    checks. So skipping the real work silently satisfies the gate.
    """
    found = []
    conditional = {n for n, j in jobs.items()
                   if isinstance(j, dict) and _skip_prone(j.get("if"))}
    _chain_watched = _jobs_whose_whole_chain_a_gate_watches(jobs)
    # A dependent whose own if: reads the upstream's outputs is deliberately gated on it:
    # the change-detection pattern, which is intentional, and whose real failure mode is
    # D4's. That exclusion happens in _job_blob, which serialises the whole job. An
    # explicit second check here was DEAD CODE and is removed; the A/B that was supposed
    # to prove it worked reported a difference of exactly zero and found it instead.
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        needs = job.get("needs")
        if not needs:
            continue
        # A dependent that can never run cannot falsely report success.
        if _never_runs(job.get("if")):
            continue
        if name in _chain_watched:
            continue
        needs_list = needs if isinstance(needs, list) else [needs]
        skippable = [n for n in needs_list if n in conditional]
        if not skippable:
            continue
        text = _job_blob(job)
        # All-or-nothing on purpose. A per-name model was built and measured here and is
        # now deleted rather than left sitting unused.
        #
        # Arhan Canli's point in the dev.to thread is right in principle: needs.X.result,
        # needs.* and toJSON(needs) are one rule, so comparing the referenced set against
        # the `needs:` list and reporting only unreferenced upstreams would stop the
        # spelling from mattering, and would stop a gate naming eight of nine needs from
        # suppressing the finding about the ninth.
        #
        # It was implemented and measured against this corpus before being rejected. It
        # surfaces 396 additional findings, D1 going 373 to 769, and classified by job
        # kind they are:
        #
        #     139  35%  ship/publish
        #      96  24%  other
        #      91  23%  reporting/cleanup
        #      66  17%  check/test
        #       4   1%  gate-named
        #
        # 58% are the two families the D2 census measured at 0 true of 27, and 1% are
        # jobs that name themselves a gate. The rule is sound; the population it reaches
        # in D1 is the one already proven false. Revisit if D1's trigger is ever narrowed
        # to jobs that are plausibly gates.
        if _reads_any_upstream_state(text):
            continue
        # Class 7: the job may consult the API instead of `needs`, in a script this
        # tool cannot parse. Only considered when the job announces itself as a gate,
        # so an ordinary job running ./build.sh is untouched.
        # Class 7 still SUPPRESSES when the script provably reads run status. What it
        # used to do on top of that, demote an unverifiable claim a tier, has nowhere to
        # go now that there are no tiers, so it only annotates.
        unverified = ""
        if _GATE_NAME.search(name):
            verdict = _script_reads_status(_delegated_status_scripts(job), base)
            if verdict is True:
                continue
            if verdict is None and _delegated_status_scripts(job):
                unverified = (" NOTE: this job shells out to a script with a token in"
                              " scope, so whether it checks upstream status could not be"
                              " verified from the workflow alone.")
        for up in skippable:
            found.append(Finding(
                detector="D1",
                job=name,
                title="gate satisfied by a skipped job",
                detail=(f"job '{name}' depends on '{up}', which is conditional. A skipped job "
                        f"reports Success, and '{name}' never reads needs.{up}.result."
                        + unverified),
                repro=(f"Open a PR where '{up}'s if: condition is false. '{up}' skips, "
                       f"'{name}' succeeds, and nothing ran."),
            ))
    return found


# Heads that cannot meaningfully fail, so masking their status masks nothing.
# echo and printf were the original two; the rest come from sampled false positives
# (`arch | sed`, `printf | sed`) and from commands that only fail on absurd input.
_CANNOT_FAIL = re.compile(
    r"^\s*(echo|printf|true|arch|pwd|hostname|whoami|id|uname|seq|yes|basename|dirname)\b")


# A pipeline whose status IS the test. `if cmd | grep -q x; then` is not a masked exit
# status, it is the idiom for asking a question, and the author wants exactly the filter's
# verdict. Eight of the nineteen D3 false positives across two hand-labelled samples were
# this shape, in `if`, `elif`, `while` and `until` conditions and behind a leading `!`.
_CONDITION_LINE = re.compile(r"^\s*(if|elif|while|until)\b|^\s*!\s")

# A value that is only printed. `echo "size: $(du -h x | cut -f1)"` masks du's status, and
# what that costs is a wrong number in a log. Without a redirect into $GITHUB_OUTPUT,
# $GITHUB_ENV or a file, nothing downstream can read it, so nothing downstream can be
# misled by it.
_ONLY_PRINTED = re.compile(r"^\s*echo\b(?!.*(>>|>|\$GITHUB_OUTPUT|\$GITHUB_ENV))")



def _substitution_bodies(line: str) -> list[str]:
    """Bodies of $( ... ), innermost first, so a pipe inside one is analysed on its own.

    Delegates to `_substitution_spans`, which respects shell quoting. The hand-rolled
    scanner this replaced counted parens blind to quotes and escapes, so an escaped paren
    inside a quoted regex closed the substitution early and returned a truncated body.
    It also had an off-by-one before that: `while i < len(line) - 1` never examined the
    final character, so a substitution closing at end of line was never closed at all.
    """
    return [line[a:b] for a, b in _substitution_spans(line)]


def _substitution_spans(text: str) -> list[tuple[int, int]]:
    r"""(start, end) of every `$( ... )` body, innermost first, respecting shell quoting.

    Three things this has to get right, each found by reading a mangled segment in a real
    finding rather than by a test:

    1. Quotes. Counting `$(` and `)` blind made an escaped paren in a quoted regex close
       the substitution early:

           version=$(grep -o 'LLVM_VERSION_\(MAJOR\|MINOR\|PATCH\) [0-9]\+' f | cut -d ' ' -f 2)

       reported its filter as `PATCH\`.

    2. A substitution body is parsed FRESH. Inside double quotes a single quote is
       literal, but inside `$( ... )` nested in double quotes it quotes again, so

           touched="$(sed -nE 's#^(packages/[^/]+)/.*##p' f | sort -u)"

       has its `)` protected by the inner single quotes. Treating the body as still
       double-quoted closed the span at `+)` and produced `touched="/.*##p' f | sort -u)"`.

    3. Process substitution. `<( ... )` and `>( ... )` take a paren too, and ignoring them
       let their closing paren close the enclosing `$(`:

           count_new_js=$(comm -1 -2 <(git diff ...) <(gh pr view ... | jq ...))

       lost everything after the first `<(...)`.
    """
    spans, stack = [], []
    i, n = 0, len(text)
    in_single = in_double = False
    while i < n:
        c = text[i]
        if in_single:
            if c == "'":
                in_single = False
            i += 1
            continue
        if c == "\\":
            i += 2                      # escaped character, whatever it is
            continue
        if c == "'" and not in_double:
            in_single = True; i += 1; continue
        if c == '"':
            in_double = not in_double; i += 1; continue
        # `$(`, `<(` and `>(` all open a paren that must be matched. A command
        # substitution body is parsed fresh, so the quote state is saved and reset.
        if c in "$<>" and i + 1 < n and text[i + 1] == "(":
            stack.append((i + 2, in_double, c))
            in_double = False
            i += 2
            continue
        if c == ")" and stack:
            start, saved_double, kind = stack.pop()
            in_double = saved_double
            if kind == "$":
                spans.append((start, i))
        i += 1
    return spans


def _strip_substitutions(text: str) -> str:
    """The text with every top-level `$( ... )` removed, so the OUTER command stands alone."""
    spans = _substitution_spans(text)
    if not spans:
        return text
    top = []
    for a, b in sorted(spans):
        if not top or a > top[-1][1]:
            top.append((a, b))
    out, prev = [], 0
    for a, b in top:
        out.append(text[prev:a - 2])    # drop the "$(" too
        prev = b + 1                    # and the ")"
    out.append(text[prev:])
    return "".join(out)


def _pipeline_candidates(line: str) -> list[tuple[str, str]]:
    """Every pipeline in this line, as (segment, filter), inner ones included.

    A line can hold more than one pipeline, at different nesting depths, and they are not
    equally guilty:

        echo "batch=$(grep -Po '...' list.txt | python3 -c '...')" | tee "$GITHUB_OUTPUT"

    The OUTER pipeline is `echo ... | tee`, whose head is echo and cannot fail. The INNER
    one is `grep | python3`, whose head can. Splitting the whole line on its last pipe
    only ever sees the outer one, so this reported `| tee` while the real masking sat in
    the substitution, and `_upstream_can_fail` then waved it through on the grounds that
    "the outer head holds a substitution we already judged benign" -- which it had not,
    because that loop only returns False for benign substitutions and falls through for
    the rest.

    Judging each pipeline against its OWN head removes the four such false positives in
    the 125-finding census and reports the right filter where one survives.
    """
    out = []
    for body in _substitution_bodies(line):
        if "|" in body:
            seg = body
            tail = seg.rsplit("|", 1)[1].strip().split()
            if tail:
                out.append((seg, tail[0]))
    outer = _strip_substitutions(line)
    if "|" in outer:
        tail = outer.rsplit("|", 1)[1].strip().split()
        if tail:
            out.append((outer, tail[0]))
    return out


def _segment_head_can_fail(segment: str) -> bool:
    """Can the command before this segment's final pipe fail?

    The segment has already been isolated from its enclosing line, so any substitution
    still inside it is part of the head and is judged with it.
    """
    head = segment.rsplit("|", 1)[0].strip()
    inner = _strip_substitutions(head).strip()
    if _CANNOT_FAIL.match(inner or head):
        # The command itself cannot fail. It can still inherit a failure from something
        # it substitutes, so those are judged too rather than assumed benign.
        return any(_segment_head_can_fail(b) if "|" in b else not _CANNOT_FAIL.match(b.strip())
                   for b in _substitution_bodies(head))
    return True


def _upstream_can_fail(line: str) -> bool:
    """Can the command BEFORE the final pipe actually fail?

    Two shapes are benign and together they were 10 of 20 sampled findings:
      echo "literal" | cut                      the head cannot fail
      echo "X=$(echo literal | cut)" >> file    the pipe lives INSIDE a substitution whose
                                                own head is echo, and splitting the whole
                                                line on its last pipe misses that.
    """
    for body in _substitution_bodies(line):
        if "|" in body:
            head = body.rsplit("|", 1)[0].strip()
            if _CANNOT_FAIL.match(head) and "$(" not in head and "`" not in head:
                return False
    head = line.rsplit("|", 1)[0].strip()
    if "$(" in head or "`" in head:
        # the outer head holds a substitution we already judged benign above
        return True
    return not _CANNOT_FAIL.match(head)


def _result_is_emptiness_checked(var: str, body: str) -> bool:
    """Did the author guard the empty case themselves, in the same step?

    `X=$(find ... | head -1)` followed by `if [ -z "$X" ]; then exit 1` is a handled
    case, not a defect. Reporting it anyway is how a tool gets uninstalled.
    """
    if not var:
        return False
    return bool(re.search(rf"-[zn]\s+\"?\$\{{?{re.escape(var)}\}}?", body))


# Can the masked status reach anything at all?
#
# `_d3_severity` decided HIGH from `exit 1` or GITHUB_OUTPUT appearing ANYWHERE in the
# step, and from the assigned variable being dereferenced ANYWHERE in it. Both are too
# coarse: one `exit 1` at the bottom of a step promoted every log-extraction pipeline
# above it, and "dereferenced" counted uses that fail loudly on an empty value.
#
# Measured on a complete hand-labelled census of all 125 D3 HIGH findings: 51.2% were
# false. These two predicates remove 38 of the 64 false ones and lose ZERO of the 61 true
# ones, taking HIGH to 29.9% false. Every rule below was evaluated against those labels
# before being written here, and two earlier versions were discarded because they cost
# true positives: one treated `echo "d=${d}" >> "$GITHUB_OUTPUT"` as "only printed", and
# one missed `export V=$(...)` and `for f in $(...)` as consumption.

# The output of this line is captured, redirected, or exported, so a wrong value escapes.



# All 6 such findings in D3's MEDIUM census were false, as were the ones in the HIGH
# census, and no labelled true finding has this shape.
#
# The residual case is a head that prints a matching line and THEN fails. That is real but
# narrow, and reporting every assertion to catch it is the trade this corpus says no to.
_TAIL_IS_ASSERTION = re.compile(r"^grep\b.*(?:\s-\w*q|\s--quiet|\s--silent)")


def _tail_is_a_content_assertion(segment: str) -> bool:
    """True when the final filter is a `grep -q`, which fails when its input is empty."""
    tail = segment.rsplit("|", 1)[1].strip() if "|" in segment else ""
    return bool(_TAIL_IS_ASSERTION.match(tail))


# A diagnostic pipeline whose output only reaches the log. `lsof | wc -l`, `df -h . | tail -1`,
# `fc-cache -f -v 2>&1 | tail -5` and `ps aux | head -20` print system state for a human; if
# the head fails, the cost is a missing line in a log, and nothing downstream reads it.
# On the 30-repo pinned corpus (Dec 2026), 41 of 102 1.0.1 D3 findings had this shape and
# all 41 were hand-labelled false; no finding labelled true did.
#
# Deliberately narrow, because a skipped finding is never seen again:
#   - Heads are system-inspection commands only. `ls` and `<tool> --version` are NOT here:
#     `ls dist/*.whl | head` and `mytool --version | head -1` are existence and install
#     checks, and masking them is the defect D3 exists to report. Bare `env`/`printenv`
#     only, since `env VAR=x make test | tee log` runs a real command.
#   - The pipeline must be the WHOLE command, not inside `$( )`, backticks or `<( )`, so
#     its output is not captured into a variable.
#   - Every later stage is a pure filter. `tee` (writes a file), `xargs` (runs commands),
#     `sed` and `awk` (both can write or run commands) and `sort -o` (any option cluster
#     containing `o`) are out, and so is any redirect other than `2>&1`, `>&2` or into
#     the exact path /dev/null, so nothing lands in a file, $GITHUB_OUTPUT, $GITHUB_ENV or
#     the summary. A last-stage grep is out too: its exit status is a check.
_DIAGNOSTIC_HEAD = re.compile(
    r"^(?:lsof|df|ps|fc-cache|free|nproc|uptime|vmstat|ulimit)(?:\s|$)"
    r"|^(?:env|printenv)\s*$")
# Filters that can only read stdin and print. `sed` and `awk` are NOT here: `sed` can write
# (`w`, `e`, `-i`, `-Ei`) and awk can run commands (`system`, `getline`, `print | "cmd"`).
# `grep` is allowed only before the last stage, since as the last stage its exit status
# (1 for no match) is a check. None of the silenced corpus findings used sed or awk, so they
# stay flagged rather than being parsed for safety.
_PURE_FILTERS = {"head", "tail", "wc", "sort", "cut", "tr", "column"}
# `2>&1`, `>&2`, `>/dev/null`, `2>/dev/null`, `&>/dev/null`. The /dev/null path must be
# EXACT: `> /dev/null.log` is a file.
_HARMLESS_REDIRECT = re.compile(r"(?:\d|&)?>&\d(?![\w.\-/])|(?:\d|&)?>\s*/dev/null(?![\w.\-/])")


def _skeleton(c: str) -> str | None:
    """`c` with every quoted span (quotes included) blanked to `_`, same length, so structure
    can be read without quoted text counting. None when a quote is left open."""
    out = []
    i, n = 0, len(c)
    while i < n:
        ch = c[i]
        if ch == "\\":
            out.append("__"[: min(2, n - i)])
            i += 2
            continue
        if ch in "'\"":
            j = i + 1
            while j < n and c[j] != ch:
                j += 2 if (ch == '"' and c[j] == "\\") else 1
            if j >= n:
                return None
            out.append("_" * (j - i + 1))
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)[:n]


def _is_diagnostic_print(command: str) -> bool:
    """True when the whole command is `<system inspection> | <filters>` printed to the log."""
    c = command.strip()
    if any(t in c for t in ("$(", "`", "<(", ">(", "\n")):
        return False
    sk = _skeleton(c)
    if sk is None:
        return False
    # Redirects: only the harmless ones may remain, then nothing that backgrounds, chains,
    # reads a file or heredoc, groups, or writes (`&`, `&&`, `;`, `<`, `>`, `>|`, `(`, `{`).
    bare = _HARMLESS_REDIRECT.sub(lambda m: "_" * len(m.group(0)), sk)
    if re.search(r"[&;<>(){}]", bare):
        return False
    cuts = [m.start() for m in re.finditer(r"\|", bare)]
    stages, prev = [], 0
    for k in cuts + [len(c)]:
        stages.append(c[prev:k].strip())
        prev = k + 1
    if len(stages) < 2 or any(not st for st in stages):
        return False
    head = re.sub(r"\s*\d?>&\d\s*$", "", stages[0]).strip()
    if not _DIAGNOSTIC_HEAD.match(head):
        return False
    for pos, st in enumerate(stages[1:], 1):
        words = st.split()
        # grep is fine in the MIDDLE: it reads and prints. As the last stage its exit
        # status (1 for no match) is itself a check, so it is not a plain filter there.
        mid_grep = words[0] == "grep" and pos < len(stages) - 1
        if words[0] not in _PURE_FILTERS and not mid_grep:
            return False
        if words[0] == "sort":
            for w in words[1:]:
                if w.startswith("--"):
                    if w.startswith(("--output", "--compress-program")):
                        return False
                elif w.startswith("-") and "o" in w:
                    return False   # `-o`, and clusters like `-uo out` or `-ro`
    return True


def _logical_lines(body: str):
    """Shell lines, joined where a pipeline continues onto the next one.

    D3 read one PHYSICAL line at a time, and a pipeline is not always one line. Three
    shapes in a hand-labelled sample broke it, all the same root cause:

        x=$(printf '%s' "$B" | tr -d '\r' \\      backslash continuation
              | sed -n 's/^A://p')

        ad="$(git log ... |                        an unclosed $( carries on
              cut -f2 | sort | uniq -d)"

    Split per line, the detector sees `cut -f2 | sort | uniq -d)"` and believes the head is
    `cut`, when the real head is `git log`. It then both misjudges whether that head can
    fail and misses that the line is a continuation of an `if`. Joining first is the only
    way the rest of the analysis is looking at a command.
    """
    buf = ""
    for raw in body.splitlines():
        buf = (buf + " " + raw.strip()) if buf else raw
        t = buf.rstrip()
        if t.endswith("\\"):
            buf = t[:-1]
            continue
        if t.endswith("|") or buf.count("$(") > buf.count(")"):
            continue
        yield buf
        buf = ""
    if buf:
        yield buf


def _defaults_run(container) -> dict:
    """`defaults.run` of a job or workflow, or {} when it is absent or not a mapping
    (`defaults: 5` is invalid YAML for GitHub but must not crash the scan)."""
    d = container.get("defaults") if isinstance(container, dict) else None
    r = d.get("run") if isinstance(d, dict) else None
    return r if isinstance(r, dict) else {}


def _effective_shell(step: dict, job: dict, doc: dict | None):
    """The shell: line GitHub will use for this step, or None when none is set.

    GitHub resolves it from the step, then the job's defaults.run, then the
    workflow's defaults.run.
    """
    for scope in (step, _defaults_run(job), _defaults_run(doc)):
        shell = scope.get("shell") if isinstance(scope, dict) else None
        if isinstance(shell, str) and shell.strip():
            return shell.strip()
    return None


def _shell_sets_pipefail(step: dict, job: dict, doc: dict | None) -> bool:
    """True when the shell that will run this step was started with pipefail.

    A BARE `shell: bash` counts: the runner expands it to
    `bash --noprofile --norc -e -o pipefail {0}` (actions/runner
    src/Runner.Worker/Handlers/ScriptHandlerHelpers.cs, and the shell table in
    GitHub's workflow syntax docs). Only an UNSPECIFIED shell on Linux or macOS is
    `bash -e {0}` with no pipefail. 1.0.0 had this backwards and flagged safe steps.
    A custom template counts only when it names pipefail as an option.
    """
    shell = _effective_shell(step, job, doc)
    if shell is None:
        return False
    if shell == "bash":
        return True
    # Only options BEFORE the {0} placeholder configure the shell; anything
    # after it is an argument to the script, so `bash -e {0} # pipefail`
    # does NOT set pipefail, though the substring test said it did.
    return bool(_PIPEFAIL_OPT.search(shell.split("{0}", 1)[0]))


# A child shell given a script that pipes and does not set pipefail itself.
_NESTED_SHELL_PIPE = re.compile(
    r"""\b(?:ba)?sh\s+-c\s+(?:"(?:(?!pipefail)[^"])*\|(?:(?!pipefail)[^"])*"|'(?:(?!pipefail)[^'])*\|(?:(?!pipefail)[^'])*')""")


def _runs_powershell(step: dict, job: dict, doc: dict | None) -> bool:
    """True when the step runs under pwsh or powershell. That is an explicit pwsh/powershell
    shell, or no shell at all on a job whose runs-on names Windows (pwsh is the default
    there). runs-on is either literal, or exactly `${{ matrix.<key> }}` where EVERY value
    the matrix can give that key is a Windows runner (see `_matrix_runner_values`).
    Anything else, including a matrix with one non-Windows or unresolvable value, is still
    judged as bash.

    This alone does NOT make a pipeline safe. The runner appends
    `if ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }`, so the
    step's status is the LAST native command's code. See `_pwsh_keeps_exit_code`."""
    shell = _effective_shell(step, job, doc)
    if shell is not None:
        words = shell.split()
        return bool(words) and words[0].lower() in ("pwsh", "powershell")
    runs_on = job.get("runs-on")
    if isinstance(runs_on, str):
        m = _MATRIX_RUNS_ON.fullmatch(runs_on.strip())
        if m:
            values = _matrix_runner_values(job, m.group(1))
            return bool(values) and all(_names_windows(v) for v in values)
    return _names_windows(runs_on)


_NOT_WINDOWS_LABEL = re.compile(r"linux|ubuntu|macos|darwin|\bmac\b|osx", re.I)


def _names_windows(runs_on) -> bool:
    """A runs-on (a label, or a list of labels for ONE runner) names a Windows runner.

    A label must say windows and none may say Linux or macOS: `[self-hosted, linux,
    windows-cross-build]` is a Linux runner that builds for Windows, and treating it as
    Windows would hide its pipelines. 1.0.1 matched the substring alone."""
    labels = [l for l in (runs_on if isinstance(runs_on, list) else [runs_on])
              if isinstance(l, str)]
    if any(_NOT_WINDOWS_LABEL.search(l) for l in labels):
        return False
    return any("${{" not in l and "windows" in l.lower() for l in labels)


# Under pwsh a pipe into one of these does not reset `$LASTEXITCODE`: they are cmdlets or
# aliases (`tee` is Tee-Object, `sort` is Sort-Object). Every other tail, `head`, `grep`,
# `findstr` and the rest, is a native program, and its exit code replaces the real one.
_PWSH_TAILS_KEEP_EXIT = {"tee", "sort"}
_PWSH_CMDLET = re.compile(
    r"(?:get|set|new|remove|add|out|write|select|sort|where|foreach|test|measure|format|"
    r"join|resolve|copy|move|clear|import|export|convertto|convertfrom|compare|start-sleep|"
    r"tee|push|pop)-[a-z]+$", re.I)
_PWSH_ALIAS = {"echo", "cd", "sl", "cat", "type", "mkdir", "md", "rm", "del", "ri", "cp",
               "copy", "mv", "move", "ls", "dir", "gci", "pwd", "sv", "sc", "ac", "gc", "%",
               "?", "ft", "fl", "select", "where", "foreach", "ni", "tee", "sort", "write",
               "sleep", "clear", "cls", "rvpa", "gl", "gi", "si", "ii"}


def _pwsh_may_run_native(cmd: str) -> bool:
    """Could this command leave a different `$LASTEXITCODE`? True unless it is clearly a
    cmdlet, a known alias, or a plain assignment of a literal. Unknown means native, so the
    answer errs toward keeping a finding."""
    c = cmd.strip()
    if not c or c.startswith("#"):
        return False
    m = re.match(r"\$[\w:{}.]+\s*[+\-*/]?=\s*(.*)$", c, re.S)
    if m:
        rhs = m.group(1).strip()
        if not rhs or (rhs[0] in "\"'$@0123456789" and "(" not in rhs):
            return False
        c = rhs
    c = re.sub(r"^[&.]\s+", "", c)
    first = c.split(None, 1)[0].strip("'\"")
    if first.lower() in _PWSH_ALIAS or _PWSH_CMDLET.match(first):
        # a cmdlet whose argument pipes into a native program is still caught, because
        # the pipeline is split into commands by the caller and each is judged
        return "|" in c and _pwsh_may_run_native(c.rsplit("|", 1)[1])
    return True


def _pwsh_keeps_exit_code(commands: list[str], idx: int, filt: str) -> bool:
    """True when the pipeline in `commands[idx]`, ending in `filt`, still decides the step's
    status under pwsh: the tail is a cmdlet or alias that leaves `$LASTEXITCODE` alone, and
    no later command in the script could be a native program that overwrites it (or the script
    reads `$LASTEXITCODE` first)."""
    if filt not in _PWSH_TAILS_KEEP_EXIT:
        return False
    for later in commands[idx + 1:]:
        if "lastexitcode" in later.lower():
            return True   # the script reads the code before anything can replace it
        if _pwsh_may_run_native(later):
            return False
    return True


# `runs-on: ${{ matrix.os }}` and nothing else. `matrix.cfg.os` is allowed: the key path
# then walks into object-valued matrix entries. An expression with any operator, a
# fromJSON, or text around it is not this shape and stays unresolved.
_MATRIX_RUNS_ON = re.compile(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*)\s*\}\}", re.I)


def _matrix_runner_values(job: dict, path: str) -> list | None:
    """Every value `matrix.<path>` can take in this job, or None when that is not knowable
    from the file.

    Found on numpy windows.yml (msvc_python_x86_arm64_no_openblas): `runs-on: ${{ matrix.os }}`
    over `os: [windows-2022, windows-11-arm]` with no shell line runs pwsh, and 1.0.1 flagged
    its `pip install ... | tee build.log` as if it were bash.

    Conservative on purpose. Values come from the base matrix list for the first key AND
    from every `include` entry that sets it; `exclude` only removes legs, so ignoring it can
    only keep a finding. None (keep flagging) when the matrix or the key's list is an
    expression, a value is not a plain string or list of strings, a value is itself an
    expression, or an `include` entry omits the key while the base matrix does not define it.
    """
    matrix = (job.get("strategy") or {}).get("matrix") if isinstance(job.get("strategy"), dict) else None
    if not isinstance(matrix, dict):
        return None
    key, *rest = path.split(".")

    def spellings(d: dict, k: str) -> list:
        # GitHub looks context properties up case-insensitively, so `matrix.OS` reads a
        # key written `os`. Two spellings of one key is ambiguous and not resolved.
        return [x for x in d if isinstance(x, str) and x.lower() == k.lower()]

    def walk(v):
        for k in rest:
            if not isinstance(v, dict):
                return _UNRESOLVED
            hits = spellings(v, k)
            if len(hits) != 1:
                return _UNRESOLVED
            v = v[hits[0]]
        return v

    values = []
    seen_spellings = set()
    hits = spellings(matrix, key)
    if len(hits) > 1:
        return None
    base = matrix[hits[0]] if hits else None
    if hits:
        seen_spellings.add(hits[0])
    if base is not None:
        if not isinstance(base, list) or not base:
            return None
        values.extend(walk(v) for v in base)
    include = matrix.get("include") or []
    if not isinstance(include, list):
        return None
    for entry in include:
        if not isinstance(entry, dict):
            return None
        hits = spellings(entry, key)
        if len(hits) > 1:
            return None
        if hits:
            seen_spellings.add(hits[0])
            values.append(walk(entry[hits[0]]))
        elif base is None:
            return None
    if len(seen_spellings) > 1 or not values:
        return None
    for v in values:
        labels = v if isinstance(v, list) else [v]
        if v is _UNRESOLVED or not labels or not all(isinstance(l, str) and "${{" not in l for l in labels):
            return None
    return values


_UNRESOLVED = object()


# `-o pipefail`, or a clustered short-option group ending in o: `-eo pipefail`.
_PIPEFAIL_OPT = re.compile(r"(?:^|\s)-[A-Za-z]*o\s+pipefail(?=\s|$)")


def _split_commands(line: str) -> list[str]:
    """Top-level simple commands of one logical line, split at `;` and `&&`.

    Quotes and $( ) / ( ) nesting are respected, and an unquoted `#` at the start
    of a word ends the line (a comment). `||` is NOT a split point: `cmd | tee x ||
    true` is an author deliberately ignoring the status and stays one command.
    A leading then/do/else keyword is dropped, so the body of a one-line `if` is
    judged as the command it is rather than as part of the condition.
    """
    out, buf, i, n = [], [], 0, len(line)
    stack: list = []            # open contexts: '"' (double quote) or '(' (paren / $( )
    while i < n:
        ch = line[i]
        top = stack[-1] if stack else None
        if ch == "\\" and i + 1 < n:
            buf.append(line[i:i + 2]); i += 2; continue
        if top == '"':
            if ch == '"':
                stack.pop()
            elif line.startswith("$(", i):
                stack.append("("); buf.append("$("); i += 2; continue
            buf.append(ch); i += 1; continue
        if ch == "'":
            j = line.find("'", i + 1)
            j = n - 1 if j == -1 else j
            buf.append(line[i:j + 1]); i = j + 1; continue
        if ch == '"':
            stack.append('"')
        elif ch == "(":
            stack.append("(")
        elif ch == ")":
            if top == "(":
                stack.pop()
        elif not stack and ch == "#" and (i == 0 or line[i - 1] in " \t;&|"):
            break
        elif not stack and (ch == ";" or line.startswith("&&", i)):
            out.append("".join(buf)); buf = []
            i += 1 if ch == ";" else 2
            continue
        buf.append(ch); i += 1
    out.append("".join(buf))
    cmds = []
    for c in out:
        c = re.sub(r"^\s*(?:then|do|else)\s+", "", c).strip()
        if c and c not in ("fi", "done", "then", "do", "else", "esac"):
            cmds.append(c)
    return cmds


def _drop_pipefail_subshells(cmd: str) -> str:
    """Blank every $( ) body that turns pipefail on for itself.

    `have=$(set -o pipefail; curl ... | sha256sum)` scopes pipefail to the
    substitution on purpose (the pristine whole-body regex accepted it, and a
    real workflow on this box is written exactly so); its pipe is covered and must
    not be judged as masked once pipefail is read as ordered state."""
    for body in _substitution_bodies(cmd):
        on = False
        for c in _split_commands(body):
            t = _pipefail_toggle(c)
            if t is not None:
                on = t
            elif "|" in c and "||" not in c:
                break
        if on:
            cmd = cmd.replace("$(" + body + ")", "$(true)")
    return cmd


def _pipefail_toggle(cmd: str):
    """True / False when this simple command is a `set` that turns pipefail on / off."""
    if not re.match(r"set\s", cmd):
        return None
    toks = cmd.split()
    state = None
    for a, b in zip(toks, toks[1:]):
        if b == "pipefail" and re.fullmatch(r"[-+][A-Za-z]*o", a):
            state = a[0] == "-"
    return state


def d3_pipe_masked_exit(jobs: dict, doc: dict | None = None) -> list[Finding]:
    """A run: step whose exit status is the LAST command in a pipe, with no pipefail.

    The step's status reports the filter's success, not the real command's. An outage
    reads as a pass.
    """
    found = []
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if not run or "|" not in str(run):
                continue
            body = str(run)
            # pipefail set on the shell line counts too: `shell: bash -eo pipefail {0}` on
            # the step, or `defaults.run.shell` on the job or the workflow. The first
            # version read only the run: body and flagged a step whose own comment
            # explained why its shell: line set pipefail (agent-graph ci.yml, 2026-10-12).
            # A pipefail shell (a bare `shell: bash` included) starts the step with
            # pipefail ON; `set +o pipefail` can still turn it off below.
            outer_pipefail = _shell_sets_pipefail(step, job, doc)
            is_pwsh = _runs_powershell(step, job, doc)
            # One finding per DISTINCT pipeline in a step, not one per step. The old
            # `break` capped a step at a single finding, so a step with two masked
            # pipelines reported whichever came first.
            seen_here: set = set()
            reported_here = False
            # pipefail is STATE, read in order: it covers only the commands after the
            # `set` that enables it, and `set +o pipefail` turns it off again. The old
            # whole-body regex matched it in a comment, in an echo string, after the
            # pipe, and after it had been disabled, and suppressed the step each time.
            pipefail_on = outer_pipefail and not is_pwsh
            commands = []
            for logical in _logical_lines(body):
                if logical.strip().startswith("#"):
                    continue
                for cmd in _split_commands(logical.strip()):
                    t = None if is_pwsh else _pipefail_toggle(cmd)
                    if t is not None:
                        pipefail_on = t
                    elif not pipefail_on or _NESTED_SHELL_PIPE.search(cmd):
                        # A child `bash -c "a | b"` starts WITHOUT pipefail whatever the
                        # parent has: numpy linux.yml custom_checks runs
                        # `bash -c "! vulture ... | grep ..."` under a workflow default of bash.
                        commands.append(_drop_pipefail_subshells(cmd))
            for idx, line in enumerate(commands):
                if "|" not in line or "||" in line:
                    continue
                if _CONDITION_LINE.search(line) or _ONLY_PRINTED.search(line):
                    continue
                if _is_diagnostic_print(line):
                    continue
                # Every pipeline on the line, inner ones included, each judged against
                # its OWN head. The old code split the whole line on its last pipe, so a
                # benign outer `echo ... | tee` hid a real `grep | python3` inside a
                # substitution, and the `break` below meant the inner one was never
                # reached even in principle.
                for segment, filt in _pipeline_candidates(line):
                    if (filt not in FILTERS and not (is_pwsh and filt == "findstr")) \
                            or not _segment_head_can_fail(segment):
                        continue
                    if _tail_is_a_content_assertion(segment):
                        continue
                    if is_pwsh and _pwsh_keeps_exit_code(commands, idx, filt):
                        continue
                    assigned = (re.match(r"([A-Za-z_][A-Za-z0-9_]*)=", line) or [None, ""])[1]
                    if _result_is_emptiness_checked(assigned, body):
                        continue
                    if (name, id(step), segment, filt) in seen_here:
                        continue
                    seen_here.add((name, id(step), segment, filt))
                    tail = [filt]
                    label = step.get("name") or line[:40]
                    found.append(Finding(
                        detector="D3",
                        job=name,
                        title="exit status masked by a pipe",
                        detail=(f"step '{label}' in job '{name}' ends a pipeline with "
                                f"'{tail[0]}' and does not set pipefail. The pipeline's status is "
                                f"{tail[0]}'s, so a failure upstream of the pipe is not seen and "
                                f"does not stop the step."),
                        repro=(f"Make the command before '| {tail[0]}' fail. That line still "
                               f"succeeds and the step carries on. Add 'set -o pipefail' and it fails correctly."),
                    ))
                    # One finding per step, still. The `break` was blamed for hiding a
                    # real inner pipeline behind a benign outer one, but that was the
                    # other bug: the outer was CHOSEN because the whole line was split on
                    # its last pipe. With candidates ordered innermost-first and each
                    # judged against its own head, the first qualifying pipeline is the
                    # guilty one, so stopping here loses nothing.
                    #
                    # Removing it was tried and measured: D3 HIGH went 94 to 125, roughly
                    # 31 additional pipelines inside steps that already reported one. None
                    # of those 31 is in the hand-labelled census, so their precision is
                    # unknown, and shipping an unmeasured 33% increase in the loudest tier
                    # is the move this whole measurement series exists to avoid.
                    reported_here = True
                    break
                if reported_here:
                    break
    return found


# Severity for D4 is decided by TWO questions the workflow file can answer:
#   does this workflow run on pull_request, so the job is a candidate required check, and
#   is the gated job a VERIFICATION job, so skipping it means nothing was checked.
# Skipping a deploy because no release was cut is intended. Skipping the tests because the
# path filter crashed is not. Without the branch-protection API this is the honest ceiling,
# and the tier says which question it could not answer.
_CHECK_JOB = re.compile(
    r"\b(test|tests|lint|check|checks|verify|typecheck|type-check|coverage|audit|"
    r"security|e2e|unit|integration|spec|validate|ci)\b", re.I)
_SHIP_JOB = re.compile(
    r"\b(deploy|publish|release|upload|notify|docs|announce|changelog|tag|sign|"
    r"docker|image|artifact)\b", re.I)


def _on_pull_request(doc: dict) -> bool:
    on = (doc or {}).get("on") or (doc or {}).get(True)
    if isinstance(on, str):
        return on == "pull_request"
    if isinstance(on, list):
        return "pull_request" in on
    if isinstance(on, dict):
        return "pull_request" in on or "pull_request_target" in on
    return False


def _needs_of(job) -> list[str]:
    n = job.get("needs") if isinstance(job, dict) else None
    if not n:
        return []
    return list(n) if isinstance(n, list) else [str(n)]


# `!cancelled()` runs on failure just as `always()` does, so a gate conditioned on it
# still sees an upstream's own `failure` result. spiceai/spiceai's e2e-gate is written
# that way, and excluding it left a finding standing whose whole chain that gate
# watches. Only `cancelled()` behaves differently, and a cancelled run is not a merge.
_ALWAYS_CONJUNCT = re.compile(r"\balways\s*\(\s*\)|!\s*cancelled\s*\(\s*\)")


def _runs_like_a_gate(cond) -> bool:
    """Looser than `_truthy_always`, and ONLY for deciding whether a gate covers its needs.

    A fan-in gate is routinely conditioned on more than always():

        if: ${{ always() && github.ref != 'refs/heads/main' }}      # astral-sh/ruff

    `_truthy_always` requires the condition to reduce to exactly always(), which is right for
    D2's own trigger ("this job always runs and still checks nothing") and wrong here: a gate
    that runs on pull requests still catches the failure D4 describes, and branch protection is
    about pull requests. Requiring the bare form left nine false D4/HIGH on ruff after the D1
    half was already fixed.

    Deliberately lenient, and the leniency is bounded: D4 exists to find a gating job that
    NOTHING looks at. A gate that exists but is conditioned is a weaker finding than HIGH, so
    suppressing it is the safer error. A condition that pins the gate to main only would not
    cover pull requests, which this does not model; that is a known limit, not an oversight.
    """
    return cond is not None and bool(_ALWAYS_CONJUNCT.search(str(cond)))


def _upstream_chain(jobs: dict, job: str) -> set[str]:
    """Every job the skip of `job` could transitively originate from."""
    seen, stack = set(), [job]
    while stack:
        for up in _needs_of(jobs.get(stack.pop(), {})):
            if up not in seen:
                seen.add(up)
                stack.append(up)
    return seen


def _jobs_whose_whole_chain_a_gate_watches(jobs: dict) -> set[str]:
    """Jobs for which a fan-in gate can see every failure that could skip them.

    D1's premise is that an upstream skips, the dependent silently skips with it, and a
    skipped job reports Success. That premise needs the SKIP to be invisible. A gate that
    needs the dependent AND every job in its upstream chain sees any real failure in that
    chain directly, by that job's own `failure` result, so the only skip that still gets
    through is a condition deliberately evaluating false, which is the author's intent and
    not a defect.

    Note which direction the transitivity runs, because the opposite form was WRONG and a
    surviving mutant proved it: suppressing a job because its PARENT is covered is unsound,
    since `needs.*.result` reports only direct needs and a failed grandparent makes the
    parent skip rather than fail. This requires the gate to need the whole chain ITSELF,
    which is strictly stricter than reading one level.

    Verified against three findings hand-labelled false for exactly this reason
    (sgl-project/sglang pr-test-mlx x2, spiceai/spiceai test-bigquery): in each one the
    gate's `needs` contains the entire chain, so nothing in it can fail unseen. Gates that
    allow a `skipped` result do not weaken this, and nearly all of them do allow it: a
    path-filtered workflow would otherwise always fail.
    """
    gates = [(n, set(_needs_of(j))) for n, j in jobs.items()
             if isinstance(j, dict) and _runs_like_a_gate(j.get("if"))
             and _reads_any_upstream_state(_job_blob(j))]
    if not gates:
        return set()
    covered = set()
    for name in jobs:
        want = _upstream_chain(jobs, name) | {name}
        if any(want <= (watched | {gate}) for gate, watched in gates):
            covered.add(name)
    return covered


# ---------------------------------------------------------------------------
# D5: a job that opted in to running after its upstream fails, then skips because it reads
# that upstream's outputs.
#
# Found on heygen-com/hyperframes (fixed in PR #5182). The required check
# "Studio: edit accuracy gate" was written
#
#     needs: [changes, studio-edit-accuracy, studio-edit-accuracy-retry]
#     if: ${{ !cancelled() && needs.changes.outputs.edit_accuracy == 'true' }}
#
# `!cancelled()` says "run even when an upstream failed". But when `changes` FAILS its
# outputs are unset, the comparison is false, the job skips, and a skipped required check
# reports Success. Four sibling jobs in the same file (build, typecheck, test,
# test-runtime-contract) were already written `needs.changes.result != 'success' || ...`,
# and each exits 1 in that case.
#
# This is the shape D4 used to own, and D4 was removed at 0 of 18. D5 is not D4 back:
#
#   1. It needs a STATUS FUNCTION in the if:. Without one GitHub prepends success(), so a
#      failed upstream skips the job whatever the rest of the condition says. That skip is
#      the ordinary "dependents of a failed job are skipped" rule, it is not caused by the
#      outputs read, and it is the population D1's census found 68% wrong. The plain
#      change-detection shape (D4_SHAPE in the tests) therefore stays silent.
#   2. The skip has to be CAUSED by the outputs read. The if: is evaluated twice with the
#      upstream failed: once with its outputs empty, as GitHub sees them, and once with
#      them unknown. Only "false with empty outputs, not provably false without them" is
#      reported, so `!= 'false'` (empty runs the job) and `success() && ...` are silent.
#   3. Any read of that upstream's result in the if:, by name, wildcard or toJSON(needs),
#      means the author consulted the conclusion, and the job is not reported.
#   4. Like D1, it is only REPORTED with --repo, when the job is a required check. The CLI
#      enforces that; this function reports the structure.
#
# What the file cannot say is whether another required check fails closed on the same
# upstream. On hyperframes four did: build, typecheck, test, and test-runtime-contract
# each exit 1 when `changes` did not succeed, so the skipped gate was a dead required
# CHECK but not a merge hole. Jobs in the same workflow that need the upstream and read
# its result are recorded as `guards` so the CLI can say which case it is, instead of the
# finding claiming more than it knows.

# A failed job still PUBLISHES its outputs: they are evaluated at the end of the job, so
# whatever its finished steps wrote is there, and only values from steps that never ran
# are missing. The failure skips the steps AFTER it, unless they opt in with a status
# function. So an output is only "unset on failure" if the step producing it would skip.
#
# microsoft/vscode pr.yml has the hyperframes shape exactly, `ripple` on
#     !cancelled() && needs.changes.outputs.ripple-changed == 'true'
# but `ripple-changed` comes from a step that is itself `if: ${{ !cancelled() }}`, so it is
# written even after an earlier step fails. Reporting that would have been a false positive.
_STEP_OUTPUT_REF = re.compile(r"steps\.([A-Za-z0-9_\-]+)\.outputs")


def _step_runs_after_failure(step) -> bool:
    """True when this step's own `if:` opts into running after an earlier step failed.

    `always()`, `failure()`, and `!cancelled()` do. `!failure()` and `!always()` do not.
    Matching the function name inside the negation treated a step that skips on failure as
    one that still writes.
    """
    text = str((step or {}).get("if") or "")
    if re.search(r"!\s*cancelled\s*\(\s*\)", text):
        return True
    stripped = re.sub(r"!\s*(?:always|failure)\s*\(\s*\)", "", text)
    return bool(re.search(r"\b(?:always|failure)\s*\(\s*\)", stripped))


def _outputs_on_failure(upjob: dict):
    """The `outputs` mapping of a FAILED `upjob`, as the evaluator should see it.

    An output is UNKNOWN when it might still be set: it references no step, any step it
    references still runs after an earlier failure, or the job calls a reusable workflow
    whose producing steps live in another file. Otherwise every producer would be skipped
    and the output is absent (null). A referenced step id that does not exist counts as
    skipped. Missing keys are null, so do not put a wildcard in the map unless the whole
    outputs object is unknown.
    """
    from .expr import UNKNOWN
    # The called workflow is not followed. Treating its outputs as empty reported skips
    # the file cannot show, so the whole outputs object stays unknown and D5 is silent.
    if upjob.get("uses"):
        return {"*": UNKNOWN}
    declared = upjob.get("outputs")
    if not isinstance(declared, dict):
        return {}
    steps = {st.get("id"): st for st in (upjob.get("steps") or [])
             if isinstance(st, dict) and st.get("id")}
    out = {}
    for key, value in declared.items():
        refs = _STEP_OUTPUT_REF.findall(str(value))
        if not refs or any(_step_runs_after_failure(steps.get(r)) for r in refs):
            out[str(key)] = UNKNOWN
    return out


def _status_scenario_failed(up: str, outputs) -> tuple[dict, dict]:
    """Contexts and status functions for "upstream `up` concluded failure"."""
    from .expr import UNKNOWN
    needs = {"*": UNKNOWN, up: {"result": "failure", "outputs": outputs}}
    return {"needs": needs}, {"always": True, "failure": True, "success": False,
                              "cancelled": False}


def _reads_result_of(text: str, up: str) -> bool:
    return bool(re.search(rf"needs\.{re.escape(up)}\.result\b", text)
                or re.search(r"needs\.\*\.result\b|needs\[\s*\*\s*\]", text)
                or _NEEDS_WHOLE_CONTEXT.search(text))


def _skips_when_upstream_fails(cond, up: str, upjob: dict | None = None) -> bool | None:
    """True when this if: is provably false after `up` fails, BECAUSE its outputs are empty.

    None when the expression could not be parsed or evaluated to a definite answer.
    """
    from . import expr as E
    s = E.strip_wrapper(cond)
    if s is None or not s:
        return None
    try:
        tree = E.parse(s)
    except E.ParseError:
        return None
    if not (E.calls(tree) & set(E.STATUS_FUNCTIONS)):
        # GitHub's implicit success() would skip on ANY upstream failure. Not D5's question.
        return False
    ctx, st = _status_scenario_failed(up, _outputs_on_failure(upjob or {}))
    empty = E.truthy(E.evaluate(tree, ctx, st))
    if empty is not False:
        return False if empty is True else None
    ctx_u, st_u = _status_scenario_failed(up, E.UNKNOWN)
    unknown_outputs = E.truthy(E.evaluate(tree, ctx_u, st_u))
    return unknown_outputs is not False


def d5_outputs_skip_on_upstream_failure(jobs: dict, doc: dict | None = None) -> list[Finding]:
    """A job that runs after upstream failure in principle, but skips because it reads the
    failed upstream's (now empty) outputs. A skipped job reports Success."""
    found = []
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        cond = job.get("if")
        if cond is None or _never_runs(cond):
            continue
        cond_text = str(cond)
        for up in _needs_of(job):
            if not re.search(rf"needs\.{re.escape(up)}\.outputs\b", cond_text):
                continue
            if _reads_result_of(cond_text, up):
                continue
            upjob = jobs.get(up)
            # An upstream that never runs cannot fail, and one not in this file is not ours.
            if not isinstance(upjob, dict) or _never_runs(upjob.get("if")):
                continue
            if _skips_when_upstream_fails(cond, up, upjob) is not True:
                continue
            guards = tuple(sorted(
                g for g, gj in jobs.items()
                if g != name and isinstance(gj, dict) and up in _needs_of(gj)
                and _runs_like_a_gate(gj.get("if"))
                and _reads_result_of(_job_blob(gj), up)))
            note = ""
            if guards:
                note = (f" NOTE: {', '.join(repr(g) for g in guards)} also need '{up}' and"
                        f" read its result; if one of them is required and fails closed, a"
                        f" failed '{up}' still blocks the merge and this is a dead check"
                        f" rather than a merge hole.")
            found.append(Finding(
                detector="D5",
                job=name,
                title="skipped when its upstream fails, reading outputs that are unset",
                detail=(f"job '{name}' runs after upstream failure ({_status_words(cond_text)}), "
                        f"but its if: reads needs.{up}.outputs and not needs.{up}.result. If "
                        f"'{up}' fails its outputs are empty, the condition is false, '{name}' "
                        f"skips, and a skipped job reports Success." + note),
                repro=(f"Make a step of '{up}' fail before the step that writes the output. "
                       f"'{name}' is skipped and its check reports Success. Guard with "
                       f"needs.{up}.result != 'success' || ..., and fail the job in that case."),
                upstream=up,
                guards=guards,
            ))
    return found


def _status_words(cond_text: str) -> str:
    words = sorted({m.group(0).replace(" ", "") for m in
                    re.finditer(r"!\s*cancelled\s*\(\s*\)|\b(?:always|failure)\s*\(\s*\)",
                                cond_text)})
    return " / ".join(words) or "a status function"


# D4 was REMOVED in 0.1.5, not demoted.
#
# It scored 0 defensible findings out of 18 in a pre-registered hand-labelled
# sample, and it was the largest detector by volume: 932 findings over 93
# repositories, 47% of everything this tool emitted. Its premise needed a
# branch-protection fact no workflow file carries, so 0.1.3 capped it below HIGH
# and left it reporting. A detector that has never once been right is not
# improved by saying it quietly; LOW still costs a reader attention, and 724 LOW
# findings cost a lot of it. Removal is the honest form of a zero.
# D2 was REMOVED in 0.1.6, on a CENSUS rather than a sample.
#
# Every one of its 27 findings across 275 repositories was hand-labelled: 0 true,
# 27 false, 0 arguable. Its trigger, always() + needs + no result read, is the
# signature of a correctly written reporting job, not of a broken gate: report,
# summary, cost, merge-reports, aggregate_reports, release_lease, and a cleanup
# job that restores an environment policy and MUST run whatever happened.
#
# The structural argument is stronger than the rate. D2 reached MEDIUM only when
# _GATE_NAME matched the job; all 27 findings were LOW, so ZERO matched. By its own
# severity logic it never once found a job it believed was a gate, while the text of
# every finding it emitted said that job's branch protection was decorative.
#
# D4 went on 0 of 18 sampled. D2 goes on 0 of 27 CENSUSED, the whole population.
# D5 is new in 1.0.0, see d5_outputs_skip_on_upstream_failure.
DETECTORS = (d1_skippable_upstream, d3_pipe_masked_exit, d5_outputs_skip_on_upstream_failure)


def active_detectors():
    return DETECTORS


def scan_workflow(doc: dict, base: pathlib.Path | None = None) -> list[Finding]:
    jobs = (doc or {}).get("jobs") or {}
    if not isinstance(jobs, dict):
        return []
    out = []
    for fn in active_detectors():
        if fn is d1_skippable_upstream:
            out.extend(fn(jobs, doc, base))
        else:
            out.extend(fn(jobs, doc))
    return out
