"""The composite action is what Marketplace reviews, so the pins are part of the suite.

A `uses:` that tracks a tag is a moving pointer, and GitHub will not list an action that
does that. hashFiles() is not a substitute for "did the log get written": it only accepts
literal path patterns, so `hashFiles(inputs.sarif-file)` never sees the input.
"""
from __future__ import annotations

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).parent.parent
ACTION = ROOT / "action.yml"


def _doc():
    return yaml.safe_load(ACTION.read_text())


def test_third_party_actions_are_pinned_to_full_shas():
    uses = [step["uses"] for step in _doc()["runs"]["steps"] if "uses" in step]
    assert len(uses) >= 2
    for ref in uses:
        repo, pin = ref.split("@", 1)
        sha = pin.split()[0]
        assert re.fullmatch(r"[0-9a-f]{40}", sha), ref
        assert "/" in repo


def test_upload_does_not_call_hashfiles_on_the_input():
    upload = next(s for s in _doc()["runs"]["steps"] if s.get("uses", "").startswith(
        "github/codeql-action/upload-sarif@"))
    assert "hashFiles" not in str(upload.get("if"))
    assert "steps.scan.outputs.sarif-file" in upload["if"]


def test_action_selftest_pins_checkout_and_runs_offline():
    """The runner job must call this action, not a copy of its steps."""
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    job = ci["jobs"]["action-selftest"]
    uses = [step.get("uses") for step in job["steps"]]
    checkout = next(u for u in uses if u and u.startswith("actions/checkout@"))
    sha = checkout.split("@", 1)[1].split()[0]
    assert re.fullmatch(r"[0-9a-f]{40}", sha), checkout
    calls = [step for step in job["steps"] if step.get("uses") == "./"]
    assert len(calls) == 4
    for step in calls:
        assert step["with"]["repo"] == ""
        assert step["with"]["upload-sarif"] == "false"
    assert calls[1]["with"]["path"] == "${{ runner.temp }}/fx"
    assert calls[1]["continue-on-error"] is True
    assert calls[2]["with"]["path"] == "${{ runner.temp }}/empty-repo"
    assert calls[2]["continue-on-error"] is True
    assert calls[3]["with"]["path"] == "${{ runner.temp }}/empty-repo"
    assert calls[3]["with"]["allow-empty"] == "true"
    check = job["steps"][-1]["run"]
    assert 'test "$CLEAN" = "0"' in check
    assert 'test "$DIRTY" = "1"' in check
    assert 'test "$DIRTY_OUTCOME" = "failure"' in check
    assert 'test "$EMPTY" = "2"' in check
    assert 'test "$EMPTY_OUTCOME" = "failure"' in check
    assert 'test "$ALLOW" = "0"' in check


def test_the_scan_script_records_deadgates_status():
    text = ACTION.read_text()
    assert "|| true" not in text
    assert "|| exit 0" not in text
    scan = next(s for s in _doc()["runs"]["steps"] if s.get("id") == "scan")
    assert scan["continue-on-error"] is True
    assert 'echo "exit-code=$rc"' in scan["run"]
    assert 'exit "$rc"' in scan["run"]
    assert '[ -s "$DG_SARIF" ]' in scan["run"]


def test_scan_script_forwards_allow_empty():
    scan = next(s for s in _doc()["runs"]["steps"] if s.get("id") == "scan")
    assert "allow-empty" in _doc()["inputs"]
    assert _doc()["inputs"]["allow-empty"]["default"] == "false"
    assert 'if [ "${DG_ALLOW_EMPTY,,}" = true ]; then args+=(--allow-empty); fi' in scan["run"]
    assert scan["env"]["DG_ALLOW_EMPTY"] == "${{ inputs.allow-empty }}"
