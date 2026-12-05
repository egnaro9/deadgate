"""1.0.2 findings are a superset of 1.0.1 findings, with zero exceptions.

tests/data/review_cases.json holds every fixture from the independent reviews of PR #6
(the /tmp/dgrev, /tmp/fx and /tmp/dgfx sets) with the number of D3 findings deadgate 1.0.1
(main, 22c7b4d) gave each. The current build must report at least that many, and must not
crash. There are no deliberate silences in this release.
"""

import json
import pathlib

import pytest
import yaml

from deadgate.detectors import d3_pipe_masked_exit

CASES = json.loads((pathlib.Path(__file__).parent / "data" / "review_cases.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["id"][:80] for c in CASES])
def test_current_build_flags_at_least_what_1_0_1_flagged(case):
    doc = yaml.safe_load(case["yaml"])
    found = len(d3_pipe_masked_exit(doc.get("jobs") or {}, doc))
    if case["v101"] is None:
        return
    assert found >= case["v101"], (
        f"{case['id']}: 1.0.1 flagged {case['v101']}, 1.0.2 flagged {found}"
    )


def test_there_are_no_exceptions_to_the_superset_rule():
    lost = []
    for case in CASES:
        doc = yaml.safe_load(case["yaml"])
        found = len(d3_pipe_masked_exit(doc.get("jobs") or {}, doc))
        if case["v101"] is not None and found < case["v101"]:
            lost.append((case["id"], case["v101"], found))
    assert lost == []
