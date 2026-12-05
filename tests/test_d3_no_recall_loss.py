"""1.0.2 findings are a superset of 1.0.1 findings, with zero exceptions.

tests/data/review_cases.json holds every fixture from the independent reviews of PR #6
(the /tmp/dgrev, /tmp/fx and /tmp/dgfx sets, plus the N1 falsy-shell repro) with the
finding set deadgate 1.0.1 (main, 22c7b4d) produced, as tuples of (detector, job, title,
detail) across every detector, not just D3 counts. The current build must report at least
that set, and must not crash. There are no deliberate silences in this release.
"""

import json
import pathlib

import pytest
import yaml

from deadgate.detectors import scan_workflow

CASES = json.loads((pathlib.Path(__file__).parent / "data" / "review_cases.json").read_text())


def _key(f):
    return (f.detector, f.job, f.title, f.detail)


@pytest.mark.parametrize("case", CASES, ids=[c["id"][:80] for c in CASES])
def test_current_build_reports_a_superset_of_the_1_0_1_finding_set(case):
    doc = yaml.safe_load(case["yaml"])
    found = {_key(f) for f in scan_workflow(doc)}
    if case["status"] != "ok":
        return
    missing = {tuple(k) for k in case["v101"]} - found
    assert not missing, f"{case['id']}: 1.0.1 findings missing from 1.0.2: {missing}"


def test_there_are_no_exceptions_to_the_superset_rule():
    lost = []
    for case in CASES:
        doc = yaml.safe_load(case["yaml"])
        found = {_key(f) for f in scan_workflow(doc)}
        if case["status"] != "ok":
            continue
        missing = {tuple(k) for k in case["v101"]} - found
        if missing:
            lost.append((case["id"], missing))
    assert lost == []


def test_n1_repro_is_in_the_fixture_set_and_reports_the_tee_finding():
    """defaults: shell bash, step shell: false, first pipe then set +o pipefail then tee."""
    case = next(c for c in CASES if c["id"].startswith("n1/"))
    doc = yaml.safe_load(case["yaml"])
    # 1.0.1 reported the tee finding, not the head finding
    assert case["status"] == "ok"
    assert any("tee" in k[3] for k in case["v101"])
    assert not any("head" in k[3] for k in case["v101"])
    found = [f for f in scan_workflow(doc) if f.detector == "D3"]
    assert len(found) == 1
    assert "tee" in found[0].detail
    assert "head" not in found[0].detail
