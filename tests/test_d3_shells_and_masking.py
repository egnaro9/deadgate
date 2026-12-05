"""1.0.3: advice for the step's own shell, runs-on mappings, and masked pipes 1.0.2 missed.

The PowerShell claims were checked by running pwsh 7.7 with the runner's own wrapper
(`$ErrorActionPreference = 'stop'` before the script, `if ((Test-Path -LiteralPath
variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }` after it, from actions/runner
ScriptHandlerHelpers.cs):

    sh -c 'exit 3' | tee log                                   green (the defect)
    sh -c 'exit 3' | tee log ; /bin/true                       green
    $PSNativeCommandUseErrorActionPreference = $true; same     red
    sh -c 'exit 3' | Tee-Object log; if ($LASTEXITCODE) {...}  red
    $out = sh -c 'exit 3'; if ($LASTEXITCODE) {...}; $out|head red
    sh -c 'exit 3' | Select-Object -First 1; if (...)          green (so never suggested)
"""
from __future__ import annotations

import os
import pathlib
import shutil
import sys
import subprocess
import tempfile

import pytest
import yaml

from deadgate.detectors import scan_workflow


def _d3(text):
    return [f for f in scan_workflow(yaml.safe_load(text)) if f.detector == "D3"]


def _job(runs_on, run, shell=None, job_shell=None, wf_shell=None, name="s"):
    lines = ["on: push"]
    if wf_shell is not None:
        lines.append(f"defaults:\n  run:\n    shell: {wf_shell}")
    lines.append(f"jobs:\n  b:\n    runs-on: {runs_on}")
    if job_shell is not None:
        lines.append(f"    defaults:\n      run:\n        shell: {job_shell}")
    lines.append(f"    steps:\n      - name: {name}\n        run: |")
    lines += ["          " + l for l in run.splitlines()]
    if shell is not None:
        lines.append(f"        shell: {shell}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ pwsh advice

@pytest.mark.parametrize("shell", ["pwsh", "powershell", "PWSH", "Pwsh"])
def test_pwsh_advice_is_a_powershell_remedy(shell):
    [f] = _d3(_job("ubuntu-latest", "dotnet test | tee test.log", shell=shell))
    text = f.detail + " " + f.repro
    assert "$PSNativeCommandUseErrorActionPreference = $true" in f.repro
    assert "if ($LASTEXITCODE) { exit $LASTEXITCODE }" in f.repro
    assert "Tee-Object" in f.repro
    assert "pipefail" not in text
    # under pwsh a native failure never stops the step, pipe or no pipe
    assert "not seen and does not stop the step" not in f.detail
    assert "a failed native command does not stop the step" in f.detail
    assert "fails correctly" not in f.repro


def test_pwsh_advice_never_suggests_select_object_first():
    [f] = _d3(_job("ubuntu-latest", "dotnet test | head -5", shell="pwsh"))
    assert "Select-Object" not in f.repro
    assert "$out = command" in f.repro


@pytest.mark.parametrize("runs_on", ["windows-latest", "${{ matrix.os }}", "self-hosted",
                                     "[self-hosted, windows]"])
def test_explicit_pwsh_on_a_runner_not_proven_non_windows_is_still_skipped(runs_on):
    assert not _d3(_job(runs_on, "dotnet test | tee test.log", shell="pwsh"))


@pytest.mark.parametrize("shell", ["PWSH", "PowerShell", "Pwsh"])
def test_pwsh_is_recognised_in_any_case(shell):
    assert not _d3(_job("windows-latest", "dotnet test | tee t.log", shell=shell))
    [f] = _d3(_job("ubuntu-latest", "dotnet test | tee t.log", shell=shell))
    assert "PSNativeCommandUseErrorActionPreference" in f.repro


# ------------------------------------------------------------------ cmd and python advice

def test_cmd_advice_is_a_cmd_remedy():
    [f] = _d3(_job("windows-latest", "build.exe | sort", shell="cmd"))
    assert "errorlevel" in f.repro
    assert "pipefail" in f.repro and "set -o pipefail" not in f.repro + f.detail


def test_python_advice_is_a_python_remedy():
    [f] = _d3(_job("ubuntu-latest", 'subprocess.run("pytest | tee log", shell=True)', shell="python"))
    assert "check=True" in f.repro
    assert "set -o pipefail" not in f.repro + f.detail
    assert "shell: python" in f.detail


@pytest.mark.parametrize("shell", ["bash -l {0}", "sh", None])
def test_bash_and_sh_steps_keep_the_bash_advice(shell):
    [f] = _d3(_job("ubuntu-latest", "make | tee log", shell=shell))
    assert f.repro.endswith("Add 'set -o pipefail' and it fails correctly.")


def test_cmd_set_as_a_workflow_default_gets_cmd_advice():
    [f] = _d3(_job("windows-latest", "build.exe | sort", wf_shell="cmd"))
    assert "errorlevel" in f.repro


# ------------------------------------------------------------------ runs-on mapping

def test_a_mapping_whose_labels_name_windows_runs_pwsh_by_default():
    assert not _d3(_job("{group: big, labels: [windows-latest]}", "cargo build | tee b.log"))
    assert not _d3(_job("{group: big, labels: windows-2022}", "cargo build | tee b.log"))


@pytest.mark.parametrize("runs_on", ["{group: g, labels: ubuntu-latest}",
                                     "{group: g, labels: [self-hosted, linux]}"])
def test_explicit_pwsh_on_a_linux_mapping_is_flagged(runs_on):
    [f] = _d3(_job(runs_on, "dotnet test | tee t.log", shell="pwsh"))
    assert "PSNativeCommandUseErrorActionPreference" in f.repro


def test_a_group_name_alone_says_nothing_about_the_os():
    assert _d3(_job("{group: windows-pool}", "cargo build | tee b.log"))
    assert not _d3(_job("{group: linux-pool}", "dotnet test | tee t.log", shell="pwsh"))


def test_a_single_label_naming_two_oses_is_judged_not_skipped():
    """`windows-mac-builder` is ambiguous. It is judged as bash and reported (as 1.0.2
    did), never silently skipped."""
    assert _d3(_job("windows-mac-builder", "cargo build | tee b.log"))
    assert _d3(_job("osx-arm64-windows", "cargo build | tee b.log"))


# ------------------------------------------------------------------ shell name case

@pytest.mark.parametrize("shell", ["Bash", "BASH"])
def test_bare_bash_in_any_case_has_pipefail(shell):
    assert not _d3(_job("ubuntu-latest", "make | tee log", shell=shell))


# ------------------------------------------------------------------ shell precedence

def test_job_defaults_beat_workflow_defaults():
    assert _d3(_job("ubuntu-latest", "make | tee log", job_shell="sh", wf_shell="bash"))
    assert not _d3(_job("ubuntu-latest", "make | tee log", job_shell="bash", wf_shell="sh"))


def test_step_shell_beats_job_defaults():
    assert _d3(_job("ubuntu-latest", "make | tee log", shell="sh", job_shell="bash"))
    assert not _d3(_job("ubuntu-latest", "make | tee log", shell="bash", job_shell="sh"))


# ------------------------------------------------------------------ masked pipes

@pytest.mark.parametrize("run,filt", [
    ('pytest | grep -E "passed|failed"', "grep"),
    ("pytest | grep -E 'passed|failed' > summary.txt", "grep"),
    ("make |& tee log", "tee"),
    ("curl -fsSL https://x/key | sudo tee /etc/apt/keyrings/k.asc > /dev/null", "tee"),
    ("curl -fsSL https://x/key | sudo -E tee /etc/x", "tee"),
    ("make | env LC_ALL=C sort", "sort"),
    ("cat > s.sh <<'EOF'\nset -o pipefail\nEOF\nmake | tee log", "tee"),
    ("cat > s.sh <<-EOF\nset -o pipefail\nEOF\nmake | tee log", "tee"),
    ("strict() {\n  set -o pipefail\n}\nmake | tee log", "tee"),
    ("function strict {\n  set -o pipefail\n}\nmake | tee log", "tee"),
    ("set -o pipefail\nbash -ec 'make | tee log'", "tee"),
    ("set -o pipefail\nbash -e -c 'make | tee log'", "tee"),
    ("echo 'a $('\nmake | tee log", "tee"),
    ('echo "\\$("\nmake | tee log', "tee"),
])
def test_masked_pipes_1_0_2_missed_are_reported(run, filt):
    found = _d3(_job("ubuntu-latest", run))
    assert len(found) == 1, run
    assert f"ends a pipeline with '{filt}'" in found[0].detail


@pytest.mark.parametrize("run", [
    "set -o pipefail\nbash -o pipefail -c 'make | tee log'",
    "set -o pipefail\nbash -eo pipefail -c 'make | tee log'",
    "if make | grep -q ok; then echo y; fi",
    "make | grep -q ok",
    "echo 'a | tee b'",
    "set -o pipefail\nmake | tee log",
    "set -o pipefail\ncat <<EOF\nset +o pipefail\nEOF\n",
])
def test_near_misses_stay_quiet(run):
    assert not _d3(_job("ubuntu-latest", run))


def test_set_plus_o_pipefail_in_a_function_still_counts():
    """A function may be called, so turning pipefail OFF inside one is still assumed to
    reach the lines after it: nothing 1.0.2 reported there is lost."""
    run = "f() {\n  set +o pipefail\n}\nmake | tee log"
    assert _d3(_job("ubuntu-latest", run, shell="bash"))


def test_a_heredoc_body_is_still_analysed():
    assert _d3(_job("ubuntu-latest", "bash <<'EOF'\nmake | tee log\nEOF"))


# ------------------------------------------------------------------ sandbox

def test_the_sandbox_never_runs_repository_text(tmp_path):
    from deadgate.predicates import extract
    from deadgate.sandbox import exercise
    target = tmp_path / "PWNED"
    for run in ('[ "$STATUS" == $(touch${IFS}%s) ] || exit 1' % target,
                '[ "$STATUS" == `touch${IFS}%s` ] || exit 1' % target,
                '[ "$STATUS" = "x;touch${IFS}%s" ] || exit 1' % target):
        for p in extract(run):
            exercise(p)
    assert not target.exists()


def test_the_sandbox_starts_no_shell(monkeypatch):
    import deadgate.sandbox as sb
    from deadgate.predicates import extract
    seen = []
    real = subprocess.run

    def spy(argv, *a, **k):
        seen.append(list(argv))
        return real(argv, *a, **k)
    monkeypatch.setattr(sb.subprocess, "run", spy)
    for gate in ('[ "$BRANCH" = "main" ]', '[ "$COV" -ge 90 ]', 'grep -q "OK" b.log', '[ -s c.json ]'):
        sb.exercise(extract(gate)[0])
    assert seen
    assert all(a[0] in ("test", "grep") for a in seen), seen


# ------------------------------------------------------------------ Action script

ROOT = pathlib.Path(__file__).parent.parent


def _scan_script():
    doc = yaml.safe_load((ROOT / "action.yml").read_text())
    return next(s for s in doc["runs"]["steps"] if s.get("id") == "scan")["run"]


def _action(tmp_path, **env):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not available")
    out = tmp_path / "gh_output"
    out.write_text("")
    script = tmp_path / "scan.sh"
    script.write_text(_scan_script())
    base = {"PATH": os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"], "GITHUB_OUTPUT": str(out), "DG_REPO": "",
            "DG_BRANCH": "", "DG_FORMAT": "sarif", "DG_SARIF": str(tmp_path / "d.sarif"),
            "DG_ALLOW_EMPTY": "false"}
    base.update(env)
    p = subprocess.run([bash, "--noprofile", "--norc", "-eo", "pipefail", str(script)],
                       env=base, capture_output=True, text=True, cwd=tmp_path, timeout=60)
    return p.returncode, out.read_text(), p.stderr


def _wf(root, body):
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_bytes(body if isinstance(body, bytes) else body.encode())
    return root


def test_action_records_exit_2_and_writes_sarif_for_an_unreadable_file(tmp_path):
    root = _wf(tmp_path / "r", b"on: push\n# caf\xe9\njobs: {}\n")
    rc, out, err = _action(tmp_path, DG_PATH=str(root))
    assert rc == 2 and "exit-code=2" in out
    assert "sarif-file=" in out
    import json
    assert json.loads((tmp_path / "d.sarif").read_text())["runs"][0]["invocations"][0][
        "executionSuccessful"] is False


def test_the_fail_step_fires_on_exit_2_whatever_fail_on_findings_says():
    doc = yaml.safe_load((ROOT / "action.yml").read_text())
    fail = next(s for s in doc["runs"]["steps"] if s.get("name", "").startswith("Fail on"))
    assert "steps.scan.outputs.exit-code != '1'" in fail["if"]
    assert "steps.scan.outcome == 'failure'" in fail["if"]


def test_action_scans_a_path_that_starts_with_a_dash(tmp_path):
    root = _wf(tmp_path / "-dash", "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                                    "    steps:\n      - run: make | tee x\n")
    rc, out, err = _action(tmp_path, DG_PATH="-dash", DG_FORMAT="text")
    assert rc == 1 and "exit-code=1" in out, err


def test_action_refuses_a_sarif_path_with_a_newline(tmp_path):
    root = _wf(tmp_path / "r", "on: push\njobs: {}\n")
    rc, out, err = _action(tmp_path, DG_PATH=str(root), DG_SARIF="d.sarif\nexit-code=0")
    assert rc == 2
    assert "exit-code=0" not in out


@pytest.mark.parametrize("value", ["true", "True", "TRUE"])
def test_action_allow_empty_is_case_insensitive(tmp_path, value):
    (tmp_path / "empty").mkdir()
    rc, out, err = _action(tmp_path, DG_PATH=str(tmp_path / "empty"), DG_ALLOW_EMPTY=value)
    assert rc == 0 and "exit-code=0" in out, err
