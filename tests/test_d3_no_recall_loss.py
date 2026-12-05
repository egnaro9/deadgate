"""1.0.2 must flag whatever 1.0.1 flags, except two deliberate one-line silences.

tests/data/review_cases.json holds every fixture from the two independent reviews of PR #6
(the reviewers' PowerShell, diagnostic, matrix and crash cases, and the earlier /tmp/fx set)
with the number of D3 findings deadgate 1.0.1 (main, 22c7b4d) gave each. The test asserts the
current build reports at least that many, and never crashes.

Deliberate silences, each needing the WHOLE script to be one plain line:
  - a read-only system-inspection pipeline (`df -h . | tail -1`)
  - a pipe into tee or sort on an all-Windows runner (`cargo build | tee build.log`)
The cases below are the only ones where 1.0.2 reports less than 1.0.1, and each is one of those.
"""

import json
import pathlib

import pytest
import yaml

from deadgate.detectors import d3_pipe_masked_exit

CASES = json.loads((pathlib.Path(__file__).parent / "data" / "review_cases.json").read_text())

# id prefix -> why it is silent now
DELIBERATE = {
    "diag#0 ": "one-line diagnostic: df -h . | tail -1",
    "diag#29 ": "one-line diagnostic with >&2",
    "pw#0 ": "one-line tee on an all-Windows matrix",
    "pw#8 ": "one-line sort on an all-Windows matrix",
    "mx#2 ": "one-line tee, matrix.OS resolves to the key os (GitHub is case-insensitive)",
    "mx#8 ": "one-line tee, an include entry without the key and the base list all Windows",
    "fx/d_nproc_jobs": "one-line diagnostic: nproc | tr -d ' '",
    "fx/m_win_true_neg_control": "one-line tee on an all-Windows matrix",
}


def _allowed(cid: str) -> bool:
    return cid.startswith(tuple(DELIBERATE))


@pytest.mark.parametrize("case", CASES, ids=[c["id"].split()[0] if " " in c["id"] else c["id"] for c in CASES])
def test_current_build_flags_at_least_what_1_0_1_flagged(case):
    doc = yaml.safe_load(case["yaml"])
    found = len(d3_pipe_masked_exit(doc.get("jobs") or {}, doc))   # must not raise
    if case["v101"] is None or found >= case["v101"]:
        return
    assert _allowed(case["id"]), f"{case['id']}: 1.0.1 flagged {case['v101']}, now {found}"


def test_exactly_the_documented_silences_remain():
    silent = []
    for case in CASES:
        doc = yaml.safe_load(case["yaml"])
        found = len(d3_pipe_masked_exit(doc.get("jobs") or {}, doc))
        if case["v101"] and found < case["v101"]:
            silent.append(case["id"])
    assert len(silent) == len(DELIBERATE), silent
