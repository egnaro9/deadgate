"""Pins the README's "Out of scope and known gaps" section to the code.

The README says no detector reads failure masked inside a step (`|| true`, `|| exit 0`,
`set +e`, `continue-on-error: true`). These tests assert that silence, so the gap stays a
documented decision: if a detector for it is ever added, this file fails and the README
section has to be rewritten in the same change.
"""
from __future__ import annotations

import textwrap

import pytest
import yaml

from deadgate.detectors import scan_workflow

MASKED_STEPS = {
    "or_true": "      - run: pytest || true\n",
    "or_exit_0": "      - run: pytest || exit 0\n",
    "set_plus_e": "      - run: |\n          set +e\n          pytest\n",
    "step_continue_on_error": "      - run: pytest\n        continue-on-error: true\n",
}


def _workflow(steps: str, job_extra: str = "") -> dict:
    text = textwrap.dedent("""\
        name: ci
        on: [pull_request]
        jobs:
          test:
            name: Test
            runs-on: ubuntu-latest
        """) + job_extra + "    steps:\n      - uses: actions/checkout@v4\n" + steps
    return yaml.safe_load(text)


@pytest.mark.parametrize("shape", sorted(MASKED_STEPS))
def test_masked_failure_in_a_step_is_not_reported(shape):
    assert scan_workflow(_workflow(MASKED_STEPS[shape])) == []


def test_job_level_continue_on_error_is_not_reported():
    doc = _workflow("      - run: pytest\n", job_extra="    continue-on-error: true\n")
    assert doc["jobs"]["test"]["continue-on-error"] is True
    assert scan_workflow(doc) == []


def test_pipe_masking_is_still_reported_by_d3():
    # The one form of masking the README says IS reported, as a control that the scan runs.
    found = scan_workflow(_workflow("      - run: pytest | tee out.txt\n"))
    assert [f.detector for f in found] == ["D3"]
