"""D5: a job that opts in to running after upstream failure, then skips on empty outputs.

The shape is heygen-com/hyperframes `Studio: edit accuracy gate` before PR #5182:

    needs: [changes, studio-edit-accuracy, studio-edit-accuracy-retry]
    if: ${{ !cancelled() && needs.changes.outputs.edit_accuracy == 'true' }}

If `changes` FAILS, its outputs are unset, the comparison is false, the gate skips, and a
skipped required check reports Success. No released deadgate flagged it: D1 excludes a
dependent whose if: reads the upstream's outputs, and D4 was removed in 0.1.5.

D5 must fire on that and stay silent on every near miss below. The near misses are the
point; D4 fired on the change-detection pattern in general and was 0 of 18.
"""
from __future__ import annotations

import pathlib
import textwrap

import pytest
import yaml

from deadgate import expr as E
from deadgate.cli import main
from deadgate.detectors import scan_workflow
from deadgate.protection import PROTECTED, Protection

CORPUS = pathlib.Path(__file__).parent.parent / "corpus"


def _d5(text: str):
    return [f for f in scan_workflow(yaml.safe_load(textwrap.dedent(text)))
            if f.detector == "D5"]


def _wf(gate_if: str, gate_needs: str = "[changes]") -> str:
    return f"""
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        outputs:
          code: ${{{{ steps.f.outputs.code }}}}
        steps: [{{id: f, run: ./detect.sh}}]
      gate:
        needs: {gate_needs}
        if: {gate_if}
        runs-on: ubuntu-latest
        steps: [{{run: ./check.sh}}]
    """


# --- the regression pair --------------------------------------------------------------

def test_hyperframes_pre_fix_gate_is_flagged():
    path = CORPUS / "broken" / "b5_outputs_gate_upstream_fails.yml"
    got = [f for f in scan_workflow(yaml.safe_load(path.read_text())) if f.detector == "D5"]
    assert [(f.job, f.upstream) for f in got] == [("studio-edit-accuracy-gate", "changes")]
    assert "!cancelled()" in got[0].detail


def test_hyperframes_post_fix_gate_is_not_flagged():
    path = CORPUS / "good" / "g10_outputs_gate_guards_result.yml"
    assert scan_workflow(yaml.safe_load(path.read_text())) == []


def test_plain_job_without_outputs_is_not_flagged():
    assert _d5(_wf("${{ !cancelled() }}")) == []
    assert _d5(_wf("${{ always() && github.event_name == 'pull_request' }}")) == []


# --- near misses ------------------------------------------------------------------------

def test_no_status_function_is_the_ordinary_dependency_skip_and_not_d5():
    """GitHub prepends success(); a failed upstream skips the job whatever the outputs say.
    That is the generic rule D1 measured at 68% wrong, so D5 does not claim it."""
    assert _d5(_wf("${{ needs.changes.outputs.code == 'true' }}")) == []
    assert _d5(_wf("needs.changes.outputs.code == 'true'")) == []


def test_success_function_skips_regardless_of_outputs():
    assert _d5(_wf("${{ success() && needs.changes.outputs.code == 'true' }}")) == []


@pytest.mark.parametrize("cond", [
    "${{ !cancelled() && (needs.changes.result != 'success' || needs.changes.outputs.code == 'true') }}",
    "${{ always() && needs.changes.result == 'success' && needs.changes.outputs.code == 'true' }}",
    "${{ always() && !contains(needs.*.result, 'failure') && needs.changes.outputs.code == 'true' }}",
    "${{ always() && toJSON(needs) != '' && needs.changes.outputs.code == 'true' }}",
])
def test_a_result_read_in_the_condition_is_not_flagged(cond):
    assert _d5(_wf(cond)) == []


def test_empty_output_that_lets_the_job_run_is_not_flagged():
    """`!= 'false'` is TRUE when the output is unset, so the job runs. Direction matters."""
    assert _d5(_wf("${{ !cancelled() && needs.changes.outputs.code != 'false' }}")) == []


def test_a_job_that_never_runs_is_not_flagged():
    assert _d5(_wf("false")) == []


def test_outputs_of_a_job_not_in_needs_is_not_this_detector():
    wf = _wf("${{ always() && needs.other.outputs.code == 'true' }}")
    assert _d5(wf) == []


def test_upstream_that_never_runs_cannot_fail():
    wf = textwrap.dedent(_wf("${{ always() && needs.changes.outputs.code == 'true' }}")).replace(
        "  changes:\n    runs-on", "  changes:\n    if: false\n    runs-on")
    assert "if: false" in wf
    assert _d5(wf) == []


def test_an_output_written_by_a_step_that_runs_after_failure_is_not_flagged():
    """A failed job still publishes the outputs its finished steps wrote. microsoft/vscode
    `ripple` reads `ripple-changed`, which a step on `if: ${{ !cancelled() }}` writes even
    after an earlier step fails, so the job does not skip for want of it."""
    wf = """
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        outputs:
          ripple-changed: ${{ steps.ripple.outputs.changed }}
        steps:
          - {id: detect, run: ./detect.sh}
          - {id: ripple, if: "${{ !cancelled() }}", run: ./ripple.sh}
      ripple:
        needs: changes
        if: ${{ !cancelled() && needs.changes.outputs.ripple-changed == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
    """
    assert _d5(wf) == []
    assert len(_d5(wf.replace('if: "${{ !cancelled() }}", ', ""))) == 1


# --- shapes that DO fire ------------------------------------------------------------------

def test_always_spelling_fires():
    got = _d5(_wf("${{ always() && needs.changes.outputs.code == 'true' }}"))
    assert [(f.job, f.upstream) for f in got] == [("gate", "changes")]


def test_bare_truthiness_of_an_output_fires():
    assert len(_d5(_wf("${{ !cancelled() && needs.changes.outputs.code }}"))) == 1


def test_not_equal_empty_string_is_false_for_null_and_fires():
    """hyperframes studio-edit-accuracy-retry: `outputs.shards != '[]' && outputs.shards != ''`.
    An unset output is null, null and '' both coerce to 0, so `!= ''` is false and it skips."""
    cond = "${{ !cancelled() && needs.changes.outputs.code != '[]' && needs.changes.outputs.code != '' }}"
    assert len(_d5(_wf(cond))) == 1


def test_unknown_other_terms_do_not_hide_a_definite_skip():
    cond = "${{ !cancelled() && github.event_name == 'pull_request' && needs.changes.outputs.code == 'true' }}"
    assert len(_d5(_wf(cond))) == 1


def test_an_unknown_alternative_that_could_run_the_job_is_not_flagged():
    cond = "${{ !cancelled() && (github.event_name == 'push' || needs.changes.outputs.code == 'true') }}"
    assert _d5(_wf(cond)) == []


def test_a_sibling_that_reads_the_result_is_recorded_as_a_guard():
    """hyperframes' `Test` needed `changes` and exited 1 when its result was not success.
    The file cannot say whether such a sibling is required; it can say that it exists."""
    wf = """
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        outputs: {code: "${{ steps.f.outputs.code }}"}
        steps: [{id: f, run: ./detect.sh}]
      gate:
        needs: [changes]
        if: ${{ !cancelled() && needs.changes.outputs.code == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
      test:
        needs: [changes]
        if: always() && (needs.changes.result != 'success' || needs.changes.outputs.code == 'true')
        runs-on: ubuntu-latest
        steps: [{run: exit 1, if: "needs.changes.result != 'success'"}]
    """
    got = _d5(wf)
    assert [(f.job, f.guards) for f in got] == [("gate", ("test",))]
    assert "dead check rather than a merge hole" in got[0].detail


# --- the CLI gate: reported only when the job is a required check -------------------------

WORKFLOW = textwrap.dedent("""
    on: [pull_request]
    jobs:
      changes:
        name: Detect changes
        runs-on: ubuntu-latest
        outputs:
          code: ${{ steps.f.outputs.code }}
        steps: [{id: f, run: ./detect.sh}]
      gate:
        name: "Studio: edit accuracy gate"
        needs: [changes]
        if: ${{ !cancelled() && needs.changes.outputs.code == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
    """)


@pytest.fixture
def tree(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(WORKFLOW)
    return tmp_path


def _with_required(monkeypatch, required):
    import deadgate.cli as cli
    monkeypatch.setattr(cli, "gh_api", lambda: object())
    monkeypatch.setattr(cli, "selftest", lambda api: (True, ""))
    monkeypatch.setattr(cli, "repo_meta", lambda repo, api: ("main", True))
    monkeypatch.setattr(cli, "fetch", lambda *a, **k: Protection(
        state=PROTECTED, required=frozenset(required), complete=True))


def test_d5_is_not_reported_without_protection_data(tree, capsys):
    rc = main([str(tree)])
    out = capsys.readouterr().out
    assert "[D5]" not in out
    assert "1 D5 finding(s) not attributable to a required check" in out
    assert rc == 0


def test_d5_is_reported_when_the_job_is_required(tree, capsys, monkeypatch):
    _with_required(monkeypatch, {"Studio: edit accuracy gate"})
    rc = main([str(tree), "--repo", "o/r"])
    out = capsys.readouterr().out
    assert "[D5]" in out and "REQUIRED" in out, out
    assert "'changes' is not attributed to a required check" in out
    assert rc == 1


def test_d5_says_so_when_the_upstream_is_itself_required(tree, capsys, monkeypatch):
    _with_required(monkeypatch, {"Studio: edit accuracy gate", "Detect changes"})
    main([str(tree), "--repo", "o/r"])
    out = capsys.readouterr().out
    assert "[D5]" in out
    assert "'changes' is itself required" in out, out
    assert "dead check, not a merge hole" in out
    # The upstream failing is the required check. It does not "fail closed on" itself.
    assert "fails closed on a failed 'changes'" not in out


def test_d5_is_suppressed_when_the_job_is_not_required(tree, capsys, monkeypatch):
    _with_required(monkeypatch, {"something-else"})
    rc = main([str(tree), "--repo", "o/r"])
    out = capsys.readouterr().out
    assert "[D5]" not in out
    assert "1 D5 finding(s) not attributable" in out
    assert rc == 0


# --- the evaluator, on the semantics D5 depends on ---------------------------------------

@pytest.mark.parametrize("expr_, want", [
    ("null == ''", True),             # both coerce to 0
    ("null != ''", False),
    ("'TRUE' == 'true'", True),       # case-insensitive
    ("null == 'true'", False),
    ("'' || 'x'", True),
    ("false && unknown.thing", False),
    ("true || unknown.thing", True),
])
def test_evaluator_semantics(expr_, want):
    assert E.truthy(E.evaluate(E.parse(expr_), {}, {})) is want


def test_evaluator_unknown_stays_unknown():
    assert E.truthy(E.evaluate(E.parse("github.event_name == 'push'"), {}, {})) is E.UNKNOWN


def test_unparseable_condition_is_no_answer_not_a_finding():
    assert _d5(_wf("\"${{ !cancelled() }} && ${{ needs.changes.outputs.code == 'true' }}\"")) == []


def test_failure_function_opts_in_and_fires():
    """`failure()` is a status function, so GitHub does not also prepend success()."""
    got = _d5(_wf("${{ failure() && needs.changes.outputs.code == 'true' }}"))
    assert [(f.job, f.upstream) for f in got] == [("gate", "changes")]
    assert "failure()" in got[0].detail


def test_an_output_survives_when_any_producer_runs_after_failure():
    """One step that still runs can leave the output set. Empty was a false positive."""
    wf = """
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        outputs:
          code: ${{ steps.early.outputs.code }}${{ steps.late.outputs.code }}
        steps:
          - {id: early, run: ./early.sh}
          - {id: late, if: always(), run: ./late.sh}
      gate:
        needs: [changes]
        if: ${{ !cancelled() && needs.changes.outputs.code == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
    """
    assert _d5(wf) == []
    assert len(_d5(wf.replace("if: always(), ", ""))) == 1


def test_reusable_workflow_outputs_are_not_treated_as_empty():
    wf = """
    on: [pull_request]
    jobs:
      changes:
        uses: ./.github/workflows/changes.yml
      gate:
        needs: [changes]
        if: ${{ always() && needs.changes.outputs.code == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
    """
    assert _d5(wf) == []


def test_negated_failure_on_a_producer_does_not_count_as_surviving():
    wf = """
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        outputs:
          code: ${{ steps.late.outputs.code }}
        steps:
          - {id: early, run: ./early.sh}
          - {id: late, if: "${{ !failure() }}", run: ./late.sh}
      gate:
        needs: [changes]
        if: ${{ !cancelled() && needs.changes.outputs.code == 'true' }}
        runs-on: ubuntu-latest
        steps: [{run: ./check.sh}]
    """
    assert len(_d5(wf)) == 1
    assert _d5(wf.replace("!failure()", "failure()")) == []
    assert _d5(wf.replace("!failure()", "always() && !failure()")) == []
