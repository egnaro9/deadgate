"""SARIF output: the same findings as text mode, in a shape code scanning accepts.

The SARIF log is a second rendering of the text report, not a second report. A finding text
mode leaves out (D1 or D5 without protection evidence) must not become a SARIF result, and
the exit code must not depend on the format.
"""
from __future__ import annotations

import inspect
import json
import pathlib
import shutil

import pytest

from deadgate import sarif as S
from deadgate.cli import main
from deadgate.detectors import active_detectors
from deadgate.protection import PROTECTED, Protection

CORPUS = pathlib.Path(__file__).parent.parent / "corpus"


def _tree(tmp_path, *fixtures):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name in fixtures:
        shutil.copy(CORPUS / "broken" / name, wf / name)
    return tmp_path


def _sarif(capsys, argv):
    rc = main([*argv, "--format", "sarif"])
    cap = capsys.readouterr()
    return rc, json.loads(cap.out), cap.err


def _with_required(monkeypatch, required):
    import deadgate.cli as cli
    monkeypatch.setattr(cli, "gh_api", lambda: object())
    monkeypatch.setattr(cli, "selftest", lambda api: (True, ""))
    monkeypatch.setattr(cli, "repo_meta", lambda repo, api: ("main", True))
    monkeypatch.setattr(cli, "fetch", lambda *a, **k: Protection(
        state=PROTECTED, required=frozenset(required), complete=True))


def test_sarif_is_valid_json_with_the_2_1_0_shape(tmp_path, capsys):
    rc, log, _ = _sarif(capsys, [str(_tree(tmp_path, "b3_pipe_masked_exit.yml"))])
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-2.1.0.json")
    (run,) = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "deadgate"
    assert driver["version"] == S.tool_version() != "unknown"
    assert [r["id"] for r in driver["rules"]] == ["D1", "D3", "D5"]
    assert run["invocations"] == [{"executionSuccessful": True}]
    assert run["results"], "b3 is a planted D3"
    for res in run["results"]:
        assert res["level"] == "warning"
        assert res["message"]["text"]
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        phys = res["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == ".github/workflows/b3_pipe_masked_exit.yml"
        assert phys["region"]["startLine"] >= 1


def test_rule_descriptions_are_the_detectors_own_docstrings():
    rules = {r["name"]: r for r in S.detector_rules()}
    for fn in active_detectors():
        first = " ".join(inspect.cleandoc(fn.__doc__).split("\n\n")[0].split())
        assert rules[fn.__name__]["shortDescription"]["text"] == first


def test_result_points_at_the_job_key_line(tmp_path, capsys):
    root = _tree(tmp_path, "b3_pipe_masked_exit.yml")
    _, log, _ = _sarif(capsys, [str(root)])
    text = (CORPUS / "broken" / "b3_pipe_masked_exit.yml").read_text().splitlines()
    for res in log["runs"][0]["results"]:
        job = res["properties"]["job"]
        line = res["locations"][0]["physicalLocation"]["region"]["startLine"]
        assert text[line - 1].strip() == f"{job}:"


def test_job_key_line_falls_back_to_line_1():
    assert S.job_key_line("jobs:\n  a:\n    runs-on: x\n", "missing") == 1
    assert S.job_key_line(": : not yaml [", "a") == 1
    assert S.job_key_line("on: push\njobs:\n  a:\n    runs-on: x\n", "a") == 3


def test_unreported_d5_is_not_a_result(tmp_path, capsys):
    """Without --repo, D5 is suppressed in text mode, so it is not a SARIF result either."""
    root = _tree(tmp_path, "b5_outputs_gate_upstream_fails.yml")
    rc, log, err = _sarif(capsys, [str(root)])
    run = log["runs"][0]
    assert [r for r in run["results"] if r["ruleId"] == "D5"] == []
    assert run["properties"]["notAttributableToRequiredCheck"] == {"D5": 1}
    assert "1 D5 finding(s) not attributable" in err
    assert rc == 0


def test_reported_d5_is_a_result(tmp_path, capsys, monkeypatch):
    _with_required(monkeypatch, {"Studio: edit accuracy gate"})
    root = _tree(tmp_path, "b5_outputs_gate_upstream_fails.yml")
    rc, log, _ = _sarif(capsys, [str(root), "--repo", "o/r"])
    (res,) = [r for r in log["runs"][0]["results"] if r["ruleId"] == "D5"]
    assert res["properties"]["job"] == "studio-edit-accuracy-gate"
    assert res["properties"]["upstream"] == "changes"
    assert "REQUIRED" in res["properties"]["branch"]
    line = res["locations"][0]["physicalLocation"]["region"]["startLine"]
    text = (CORPUS / "broken" / "b5_outputs_gate_upstream_fails.yml").read_text().splitlines()
    assert text[line - 1] == "  studio-edit-accuracy-gate:"
    assert rc == 1


@pytest.mark.parametrize("fixtures", [
    ("b3_pipe_masked_exit.yml",),
    ("b5_outputs_gate_upstream_fails.yml",),
    ("b2_skippable_upstream.yml", "b4_pipe_masked_multiline.yml"),
])
def test_exit_code_and_result_count_match_text_mode(tmp_path, capsys, fixtures):
    root = str(_tree(tmp_path, *fixtures))
    rc_text = main([root])
    text = capsys.readouterr().out
    rc_sarif, log, _ = _sarif(capsys, [root])
    assert rc_sarif == rc_text
    assert len(log["runs"][0]["results"]) == text.count("\n[D") + text.startswith("[D")


def test_text_mode_is_unchanged_by_the_format_flag(tmp_path, capsys):
    root = str(_tree(tmp_path, "b3_pipe_masked_exit.yml", "b5_outputs_gate_upstream_fails.yml"))
    rc_default = main([root])
    default = capsys.readouterr()
    rc_text = main([root, "--format", "text"])
    explicit = capsys.readouterr()
    assert (rc_default, default.out, default.err) == (rc_text, explicit.out, explicit.err)
    assert default.out.startswith("[D3] .github/workflows/b3_pipe_masked_exit.yml::")
    assert default.out.rstrip().endswith(
        "2 workflow file(s), 1 finding(s), 1 D5 finding(s) not attributable to a required check")


def test_output_file(tmp_path, capsys):
    root = _tree(tmp_path / "repo", "b3_pipe_masked_exit.yml")
    dest = tmp_path / "out.sarif"
    rc = main([str(root), "--format", "sarif", "--output", str(dest)])
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "1 finding(s)" in cap.err
    assert json.loads(dest.read_text())["runs"][0]["results"]
    assert rc == 1


def test_text_output_file_holds_the_text_report(tmp_path, capsys):
    root = str(_tree(tmp_path / "repo", "b3_pipe_masked_exit.yml"))
    rc = main([root])
    want = capsys.readouterr().out
    dest = tmp_path / "out.txt"
    assert main([root, "--output", str(dest)]) == rc
    assert capsys.readouterr().out == ""
    assert dest.read_text() == want


def test_unreadable_file_exits_2_with_a_failed_invocation(tmp_path, capsys):
    root = _tree(tmp_path, "b3_pipe_masked_exit.yml")
    (root / ".github" / "workflows" / "bad.yml").write_text("jobs: [unclosed\n")
    rc, log, _ = _sarif(capsys, [str(root)])
    run = log["runs"][0]
    assert rc == 2
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "UNREADABLE" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
    assert run["results"] == []


def test_no_workflows_is_an_empty_log(tmp_path, capsys):
    # Nothing scanned is not clean, in SARIF as in text: exit 2, empty results,
    # and a failed invocation so a code-scanning upload cannot look like a pass.
    rc, log, _ = _sarif(capsys, [str(tmp_path)])
    assert rc == 2
    run = log["runs"][0]
    assert run["results"] == []
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "no workflow files" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_no_workflows_allow_empty_is_a_successful_empty_log(tmp_path, capsys):
    rc, log, _ = _sarif(capsys, [str(tmp_path), "--allow-empty"])
    assert rc == 0
    assert log["runs"][0]["results"] == []
    assert log["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_missing_path_exits_2_with_a_failed_invocation(tmp_path, capsys):
    rc, log, _ = _sarif(capsys, [str(tmp_path / "no-such-dir")])
    assert rc == 2
    run = log["runs"][0]
    assert run["results"] == []
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "not a directory" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
