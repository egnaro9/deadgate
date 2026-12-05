"""Regression tests for the independent reviews of 1.0.2 (PR #6).

1.0.2 ships with no new silences. A skip 1.0.1 did not already have is not added.
The changes that remain only add findings 1.0.1 missed, or stop a crash.
"""

import textwrap

import pytest
import yaml

from deadgate.detectors import scan_workflow

PIPE = "python -m pip install . -v 2>&1 | tee build.log"


def _d3(workflow: str) -> list:
    doc = yaml.safe_load(textwrap.dedent(workflow))
    return [f for f in scan_workflow(doc) if f.detector == "D3"]


def _job(runs_on: str, run: str, matrix: str = "", shell: str = "") -> str:
    body = textwrap.indent(textwrap.dedent(run).strip("\n"), " " * 14)
    sh = f"      - shell: {shell}\n        run: |\n" if shell else "      - run: |\n"
    return (f"on: push\njobs:\n  b:\n    runs-on: {runs_on}\n{matrix}"
            f"    steps:\n{sh}{body}\n")


WIN_MATRIX = "    strategy:\n      matrix:\n        os: [windows-latest, windows-2022]\n"


# ---------------------------------------------------------------- 1.0.1 Windows / pwsh skips, kept

@pytest.mark.parametrize("runs_on, shell", [
    ("windows-latest", ""),
    ("windows-2022", ""),
    ("[self-hosted, windows, x64]", ""),
    ("windows-latest", "pwsh"),
    ("windows-2022", "powershell"),
])
@pytest.mark.parametrize("run", [
    PIPE,
    PIPE + "\npython -m pip list",
    "python -m pytest | findstr /v DEBUG",
    "cargo build | tee log",
    "cargo metadata | jq -r .x | tee out.txt",
    "cargo test | findstr ok | tee out.txt",
    'bash -c "false | head" | tee log',
    "Write-Host done\n" + PIPE,
])
def test_literal_windows_and_explicit_pwsh_on_windows_stay_silent(runs_on, shell, run):
    """1.0.1 skipped the whole step. 1.0.2 does the same, so it adds no new findings here."""
    assert not _d3(_job(runs_on, run, shell=shell))


def test_explicit_pwsh_on_an_unresolved_matrix_stays_silent():
    """1.0.1 skipped any explicit pwsh shell. A matrix runner is not proven non-Windows."""
    assert not _d3(_job("${{ matrix.os }}", PIPE, WIN_MATRIX, shell="pwsh"))


# ---------------------------------------------------------------- new findings only

def test_explicit_pwsh_on_a_linux_runner_is_flagged_because_tee_is_native_there():
    assert len(_d3(_job("ubuntu-latest", PIPE, shell="pwsh"))) == 1
    assert len(_d3(_job("ubuntu-latest", "python -m pytest | sort", shell="pwsh"))) == 1
    assert len(_d3(_job("macos-latest", PIPE, shell="powershell"))) == 1


def test_explicit_pwsh_on_a_linux_label_list_is_flagged():
    assert len(_d3(_job("[self-hosted, linux, windows-cross-build]", PIPE, shell="pwsh"))) == 1


@pytest.mark.parametrize("runs_on", [
    "[self-hosted, linux, windows-cross-build]",
    "[self-hosted, macOS, windows-vm-host]",
    "ubuntu-windows-builder",
])
def test_a_linux_or_macos_runner_with_windows_in_a_label_is_not_windows(runs_on):
    assert len(_d3(_job(runs_on, "pip install -r r.txt | tee build.log"))) == 1


def test_a_windows_self_hosted_label_list_is_still_windows():
    assert not _d3(_job("[self-hosted, windows, x64]", "pip install -r r.txt | tee build.log"))


def test_an_all_windows_matrix_without_a_shell_is_flagged():
    """Matrix runs-on is not resolved, as in 1.0.1."""
    assert len(_d3(_job("${{ matrix.os }}", PIPE, WIN_MATRIX))) == 1


def test_explicit_bash_on_windows_still_follows_bash_rules():
    assert not _d3(_job("windows-latest", PIPE, shell="bash"))
    assert len(_d3(_job("windows-latest", PIPE, shell="sh"))) == 1


# ---------------------------------------------------------------- robustness

@pytest.mark.parametrize("defaults", [
    "defaults: 5",
    "defaults: [a, b]",
    "defaults: {run: 7}",
    "defaults: {run: [1]}",
    "defaults: {run: {shell: 5}}",
    "defaults: {run: {shell: ' '}}",
    "defaults: null",
])
@pytest.mark.parametrize("where", ["workflow", "job"])
def test_malformed_defaults_do_not_crash_and_do_not_hide_a_finding(defaults, where):
    wf = ("on: push\n" + (defaults + "\n" if where == "workflow" else "") +
          "jobs:\n  b:\n    runs-on: ubuntu-latest\n" +
          ("    " + defaults + "\n" if where == "job" else "") +
          "    steps:\n      - run: python -m pytest | tail -5\n")
    assert len(_d3(wf)) == 1


def test_nonstring_shell_does_not_fall_through_to_the_windows_default():
    """`shell: 5` and `shell: [pwsh]` are not pwsh, so 1.0.1 flagged them."""
    for sh in ["5", "[pwsh]"]:
        wf = ("on: push\njobs:\n  b:\n    runs-on: windows-latest\n    steps:\n"
              f"      - shell: {sh}\n        run: python -m pytest | tail -5\n")
        assert len(_d3(wf)) == 1, sh


def test_blank_shell_is_treated_as_unset_and_does_not_crash():
    """1.0.1 crashed on a whitespace-only shell (`split()[0]`). An empty shell is unset,
    so a literal Windows runner still uses pwsh and is skipped, as `shell: ''` was in 1.0.1."""
    wf = ("on: push\njobs:\n  b:\n    runs-on: windows-latest\n    steps:\n"
          "      - shell: ' '\n        run: python -m pytest | tail -5\n")
    assert not _d3(wf)


N1_RUN = """python t.py | head -n 5
set +o pipefail
make | tee l
"""


@pytest.mark.parametrize("step_shell", [False, 0, 0.0, [], {}])
def test_n1_falsy_step_shell_falls_through_to_bash_defaults(step_shell):
    """defaults.run.shell is bash (pipefail on). A falsy step shell is unset, as in 1.0.1,
    so the first pipe is covered and the finding is the later `make | tee` after `set +o
    pipefail`."""
    doc = {
        "on": "push",
        "defaults": {"run": {"shell": "bash"}},
        "jobs": {"b": {
            "runs-on": "ubuntu-latest",
            "steps": [{"shell": step_shell, "run": N1_RUN}],
        }},
    }
    found = [f for f in scan_workflow(doc) if f.detector == "D3"]
    assert len(found) == 1
    assert "tee" in found[0].detail
    assert "head" not in found[0].detail


def test_pwsh_on_linux_fix_advice_is_powershell_not_pipefail():
    found = _d3(_job("ubuntu-latest", "python -m pip install . | tee build.log", shell="pwsh"))
    assert len(found) == 1
    assert "set -o pipefail" not in found[0].detail
    assert "set -o pipefail" not in found[0].repro
    assert "$LASTEXITCODE" in found[0].detail or "$LASTEXITCODE" in found[0].repro
