"""No finding an earlier release reported is lost, except the documented corrections.

tests/data/review_cases.json holds every fixture from the independent reviews of PR #6 with
the finding set deadgate 1.0.1 (main, 22c7b4d) produced. tests/data/review_cases_v102.json
holds the set the released 1.0.2 wheel produced on the same fixtures
(bench/review_cases_baseline.py). The current build must report at least those findings
and must not crash.

The unit is the STEP: (detector, job, title, step) for D3, and the full finding for D1 and
D5. D3 reports one pipeline per step, so when 1.0.3 starts seeing an earlier masked
pipeline in a step (a quoted `|` in a filter's argument used to hide it) the step is still
reported, with that earlier filter. The advice text is not part of the key either, because
1.0.3 gives cmd, python and pwsh steps advice for their own shell; a separate test pins the
bash and sh text byte for byte.

Two kinds of finding are deliberately no longer reported, and nothing else may be lost:

  CASE  `shell: Bash` (any case but `bash`). The runner looks shell names up
        case-insensitively, so `Bash` gets the bare-bash template with pipefail (or, on a
        case-sensitive Linux file system, fails to start, which fails the step). Either way
        nothing is masked.
  MAP   no shell, and a `runs-on: {group: ..., labels: ...}` mapping whose labels name
        Windows. The step runs under pwsh exactly like the string form `windows-latest`,
        which 1.0.1 and 1.0.2 already skipped; 1.0.2 only failed to read the mapping.
"""
import json
import pathlib
import re

import pytest
import yaml

from deadgate.detectors import _effective_shell, _names_windows, _shell_kind, scan_workflow

DATA = pathlib.Path(__file__).parent / "data"
CASES = json.loads((DATA / "review_cases.json").read_text())
V102 = json.loads((DATA / "review_cases_v102.json").read_text())
_STEP = re.compile(r"^step '(.*)' in job '(.*)' ends a pipeline with '([^']*)'", re.S)


def _key(detector, job, title, detail):
    if detector == "D3":
        m = _STEP.match(detail)
        return (detector, str(job), title, m.group(1) if m else detail)
    return (detector, str(job), title, detail)


def _found(doc):
    return [(f.detector, f.job, f.title, f.detail) for f in scan_workflow(doc)]


def _steps_for(job, label):
    """The run: steps of a job that a D3 finding labelled `label` can be about: the step
    with that name, or an unnamed step whose script contains the label (D3 labels an
    unnamed step with the start of the flagged line)."""
    for step in job.get("steps") or []:
        if not isinstance(step, dict) or not isinstance(step.get("run"), str):
            continue
        if step.get("name") == label or (not step.get("name") and label in step["run"]):
            yield step


def _documented_exception(doc, key):
    """CASE or MAP (see the module docstring) for this lost key, else None."""
    if key[0] != "D3":
        return None
    job = (doc.get("jobs") or {}).get(key[1])
    if not isinstance(job, dict):
        return None
    for step in _steps_for(job, key[3]):
        shell = _effective_shell(step, job, doc)
        if shell is not None and shell.lower() == "bash" and shell != "bash":
            return "CASE"
        if shell is None and isinstance(job.get("runs-on"), dict) and _names_windows(job["runs-on"]):
            return "MAP"
    return None


def _lost(doc, baseline):
    found = {_key(*f) for f in _found(doc)}
    missing = {_key(*f) for f in baseline} - found
    return {k for k in missing if _documented_exception(doc, k) is None}


@pytest.mark.parametrize("case", CASES, ids=[c["id"][:80] for c in CASES])
def test_current_build_reports_a_superset_of_the_1_0_1_finding_set(case):
    doc = yaml.safe_load(case["yaml"])
    _found(doc)                                     # must not crash
    if case["status"] != "ok":
        return
    lost = _lost(doc, case["v101"])
    assert not lost, f"{case['id']}: 1.0.1 findings missing: {lost}"


@pytest.mark.parametrize("case", CASES, ids=[c["id"][:80] for c in CASES])
def test_current_build_reports_a_superset_of_the_1_0_2_finding_set(case):
    baseline = V102["cases"][case["id"]]
    assert baseline is not None, "1.0.2 did not crash on any review case"
    doc = yaml.safe_load(case["yaml"])
    lost = _lost(doc, baseline)
    assert not lost, f"{case['id']}: 1.0.2 findings missing: {lost}"


def test_there_are_no_exceptions_beyond_the_two_documented_ones():
    lost, excused = [], []
    for case in CASES:
        doc = yaml.safe_load(case["yaml"])
        found = {_key(*f) for f in _found(doc)}
        for base in (case["v101"] if case["status"] == "ok" else [], V102["cases"][case["id"]]):
            for k in {_key(*f) for f in base} - found:
                why = _documented_exception(doc, k)
                (excused if why else lost).append((case["id"], k, why))
    assert lost == []
    # The two corrections are real and visible in the fixtures, not vacuous.
    assert {w for _, _, w in excused} == {"MAP"}


def test_bash_and_sh_advice_is_byte_identical_to_1_0_2():
    """Only cmd, python and pwsh steps got new advice. Every 1.0.2 D3 finding whose text
    is the bash advice is reported with exactly that text, unless it is a documented
    exception."""
    checked = 0
    for case in CASES:
        doc = yaml.safe_load(case["yaml"])
        found = set(_found(doc))
        for f in V102["cases"][case["id"]]:
            if f[0] == "D3" and "does not set pipefail" in f[3]:
                k = _key(*f)
                if _documented_exception(doc, k):
                    continue
                job = doc["jobs"][f[1]]
                kinds = {_shell_kind(step, job, doc) for step in _steps_for(job, k[3])}
                if kinds != {"sh"}:
                    continue
                checked += 1
                assert tuple(f) in found, (case["id"], f)
    assert checked > 100


def test_n1_repro_is_in_the_fixture_set_and_reports_the_tee_finding():
    """defaults: shell bash, step shell: false, first pipe then set +o pipefail then tee."""
    case = next(c for c in CASES if c["id"].startswith("n1/"))
    doc = yaml.safe_load(case["yaml"])
    assert case["status"] == "ok"
    assert any("tee" in k[3] for k in case["v101"])
    assert not any("head" in k[3] for k in case["v101"])
    found = [f for f in scan_workflow(doc) if f.detector == "D3"]
    assert len(found) == 1
    assert "tee" in found[0].detail
    assert "head" not in found[0].detail
