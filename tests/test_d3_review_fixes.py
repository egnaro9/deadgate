"""Regression tests for the independent review of 1.0.2 (PR #6, head 318c7ba).

Each case reproduces a fixture the reviewer used. The rule behind all of them: a skip is
never seen again, so every skip is as narrow as the evidence and anything ambiguous keeps
reporting.

PowerShell facts these rely on were checked with PowerShell 7.4.6, running the same
wrapper the runner uses (`... ; if ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit
$LASTEXITCODE }`):
  python (exit 3) | Tee-Object f                        -> step exits 3  (code survives)
  python (exit 3) | Tee-Object f ; python -c "..."      -> step exits 0  (later native wins)
  python (exit 3) | Tee-Object f ; Write-Host done      -> step exits 3
"""

import textwrap

import pytest
import yaml

from deadgate.detectors import _is_diagnostic_print, scan_workflow


def _d3(workflow: str) -> list:
    doc = yaml.safe_load(textwrap.dedent(workflow))
    return [f for f in scan_workflow(doc) if f.detector == "D3"]


def _job(runs_on: str, run: str, matrix: str = "", shell: str = "") -> str:
    """One job. `matrix` is a pre-indented strategy block; `run` is a literal block."""
    body = textwrap.indent(textwrap.dedent(run).strip("\n"), " " * 14)
    return (f"on: push\njobs:\n  b:\n    runs-on: {runs_on}\n{matrix}"
            f"    steps:\n      - {'shell: ' + shell + chr(10) + '        ' if shell else ''}run: |\n{body}\n")


WIN_MATRIX = "    strategy:\n      matrix:\n        os: [windows-latest, windows-2022]\n"
PIP_TEE = "python -m pip install . -v 2>&1 | tee build.log"


# ---------------------------------------------------------------- 1. pwsh exit code

TARGETS = [
    pytest.param("${{ matrix.os }}", WIN_MATRIX, "", id="all-windows-matrix"),
    pytest.param("windows-latest", "", "", id="literal-windows"),
    pytest.param("ubuntu-latest", "", "pwsh", id="explicit-pwsh"),
    pytest.param("windows-2022", "", "powershell", id="explicit-powershell"),
]


@pytest.mark.parametrize("runs_on, matrix, shell", [t.values for t in TARGETS if t.id != "explicit-pwsh"])
def test_a_one_line_pipe_into_tee_on_windows_is_not_flagged(runs_on, matrix, shell):
    assert not _d3(_job(runs_on, PIP_TEE, matrix, shell))


def test_explicit_pwsh_on_a_linux_runner_is_flagged_because_tee_is_native_there():
    assert len(_d3(_job("ubuntu-latest", PIP_TEE, "", "pwsh"))) == 1
    assert len(_d3(_job("ubuntu-latest", "python -m pytest | sort", "", "pwsh"))) == 1


@pytest.mark.parametrize("runs_on, matrix, shell", TARGETS)
def test_a_later_native_command_resets_lastexitcode_so_the_pipe_is_flagged(runs_on, matrix, shell):
    """Reviewer's /tmp/fx/real: `pip install | tee` then `python -m pip list`."""
    assert len(_d3(_job(runs_on, PIP_TEE + "\npython -m pip list", matrix, shell))) == 1


@pytest.mark.parametrize("runs_on, matrix, shell", TARGETS)
def test_a_native_filter_tail_is_flagged_under_pwsh(runs_on, matrix, shell):
    """`findstr` is a native program: its exit code replaces pytest's."""
    assert len(_d3(_job(runs_on, "python -m pytest | findstr /v DEBUG", matrix, shell))) == 1


@pytest.mark.parametrize("tail", ["head -5", "grep ERROR", "tail -3"])
def test_other_native_tails_are_flagged_under_pwsh(tail):
    assert len(_d3(_job("windows-latest", f"python -m pytest | {tail}"))) == 1


@pytest.mark.parametrize("later", [
    "Write-Host done",
    "Write-Output 'done'",
    "$x = 'literal'",
    "cd build",
    "Set-Location build",
    "Get-ChildItem",
    "New-Item -ItemType Directory out",
    "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
    "echo $LASTEXITCODE",
    "$LASTEXITCODE = 0",
    "$global:LASTEXITCODE = 0",
    "$LASTEXITCODE = 0; python -m pip list",
    "python -m pip list",
    "git status",
    "& .\\tool.exe --check",
    "$out = python --version",
    "$x = $(python --version)",
    'Write-Host "sha $(git rev-parse --short HEAD)"',
    "Get-ChildItem dist\\*.exe | ForEach-Object { signtool sign /a $_.FullName }",
    "foreach ($f in 1..3) { & signtool sign $f }",
    "(python --version)",
    "some-unknown-command",
    "if ($true) { npm test }",
    "Get-Content x | python filter.py",
])
def test_any_second_command_keeps_the_pipe_flagged(later):
    """No PowerShell parsing: the skip needs the script to be exactly one pipeline line."""
    assert len(_d3(_job("windows-latest", PIP_TEE + "\n" + later))) == 1
    assert len(_d3(_job("${{ matrix.os }}", PIP_TEE + "\n" + later, WIN_MATRIX))) == 1


def test_a_native_command_BEFORE_the_pipe_also_keeps_the_finding():
    assert len(_d3(_job("windows-latest", "python --version\n" + PIP_TEE))) == 1


@pytest.mark.parametrize("line", [
    "cargo build $env:FLAGS | tee build.log",
    "cargo build (Get-Item x) | tee build.log",
    "cargo build | tee build.log # note",
    "cargo build & | tee build.log",
    "cargo build | tee build.log > out.txt",
    "cargo build | % { $_ } | tee build.log",
])
def test_one_line_but_not_a_plain_pipeline_is_flagged(line):
    assert len(_d3(_job("windows-latest", line))) == 1


@pytest.mark.parametrize("script", [
    "# header\n\ncargo build | tee build.log\n\n# footer",
    "cargo build 2>&1 | tee build.log",
    "cargo build | sort",
])
def test_blank_and_comment_lines_around_a_single_pipeline_are_ignored(script):
    assert not _d3(_job("windows-latest", script))


def test_semicolon_chained_native_command_is_a_later_command():
    assert len(_d3(_job("windows-latest", PIP_TEE + "; python -m pip list"))) == 1


def test_pwsh_does_not_use_bash_pipefail_toggles():
    """`set -o pipefail` is not a PowerShell command and must not switch the finding off."""
    assert len(_d3(_job("windows-latest", "set -o pipefail\n" + PIP_TEE + "\npython -m pip list"))) == 1


def test_explicit_bash_on_windows_still_follows_bash_rules():
    assert not _d3(_job("windows-latest", PIP_TEE, shell="bash"))
    assert len(_d3(_job("windows-latest", PIP_TEE, shell="sh"))) == 1


# ---------------------------------------------------------------- windows detection

@pytest.mark.parametrize("runs_on", [
    "[self-hosted, linux, windows-cross-build]",       # reviewer's /tmp/fx/lit
    "[self-hosted, macOS, windows-vm-host]",
    "ubuntu-windows-builder",
])
def test_a_linux_or_macos_runner_with_windows_in_a_label_is_not_windows(runs_on):
    assert len(_d3(_job(runs_on, "pip install -r r.txt | tee build.log"))) == 1


def test_a_windows_self_hosted_label_list_is_still_windows():
    assert not _d3(_job("[self-hosted, windows, x64]", "pip install -r r.txt | tee build.log"))


def test_matrix_value_that_is_a_label_list_with_linux_is_not_windows():
    m = ("    strategy:\n      matrix:\n"
         "        os: [[self-hosted, linux, windows-cross-build]]\n")
    assert len(_d3(_job("${{ matrix.os }}", "pip install -r r.txt | tee build.log", m))) == 1


def test_matrix_key_spelled_in_two_cases_is_ambiguous_and_flagged():
    """GitHub reads `matrix.OS` case-insensitively, so `os` and `OS` collide."""
    m = ("    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        OS: [windows-latest]\n")
    assert len(_d3(_job("${{ matrix.OS }}", "pip install -r r.txt | tee build.log", m))) == 1


def test_matrix_key_lookup_ignores_case_when_unambiguous():
    m = "    strategy:\n      matrix:\n        OS: [windows-latest]\n"
    assert not _d3(_job("${{ matrix.os }}", "pip install -r r.txt | tee build.log", m))


def test_matrix_include_spelling_that_differs_from_the_base_key_is_ambiguous():
    m = ("    strategy:\n      matrix:\n        os: [windows-latest]\n"
         "        include:\n          - OS: ubuntu-latest\n")
    assert len(_d3(_job("${{ matrix.os }}", "pip install -r r.txt | tee build.log", m))) == 1


# ---------------------------------------------------------------- 2 and 3. diagnostics

@pytest.mark.parametrize("run", [
    "df -h | tail -1 & python -m pytest | tail -5",    # d_background_mid
    "df -h | tail -1 &",
    "lsof | wc -l & python -m pytest",
    "ps aux | head & ps aux | tail",
    "df -h | tail -1 && python -m pytest | tail -5",   # also rejected if handed the whole line
    "df -h | tail -1 ; python -m pytest | tail -5",
    "df -h | tail -1\npython -m pytest | tail -5",
    "df -h | tail -1 |& tail",
])
def test_chained_or_backgrounded_commands_are_not_a_diagnostic_print(run):
    assert not _is_diagnostic_print(run)


def test_a_mid_line_ampersand_still_reports_the_real_pipeline():
    found = _d3(_job("ubuntu-latest", "df -h | tail -1 & python -m pytest | tail -5"))
    assert len(found) == 1


@pytest.mark.parametrize("run", [
    "ps aux | sort -uo f",                 # d_sort_combined_o
    "ps aux | sort -ro f",
    "ps aux | sort -o f",
    "ps aux | sort --output=f",
    "ps aux | sort --compress-program=sh",
    "ps aux | sed -Ei s/a/b/ f",           # d_sed_combined_i
    "ps aux | sed -ni s/a/b/p f",
    "ps aux | sed -i s/a/b/ f",
    "ps aux | sed --in-place s/a/b/ f",
    "ps aux | sed 'w out.txt'",            # d_sed_w
    "ps aux | sed -n 's/a/b/w out.txt'",
    "ps aux | sed '1e id'",                # d_sed_e
    "ps aux | sed 's/a/b/e'",
    "ps aux | sed -e p",
    "ps aux | awk '{print > \"f\"}'",
    "ps aux | awk '{print | \"sh\"}'",
    "ps aux | awk 'BEGIN{\"id\" | getline x}'",
    "ps aux | awk 'BEGIN{system(\"id\")}'",
])
def test_filters_that_can_write_or_run_commands_are_not_a_diagnostic_print(run):
    assert not _is_diagnostic_print(run)


@pytest.mark.parametrize("run", [
    "ps aux | sort -uo f",
    "ps aux | sed -Ei s/a/b/ f",
    "ps aux | sed 'w out.txt'",
    "ps aux | sed '1e id'",
])
def test_those_steps_are_reported_by_d3(run):
    assert len(_d3(_job("ubuntu-latest", run))) == 1


@pytest.mark.parametrize("run", [
    "df -h 2>&1 | tail -1",
    "df -h >&2 | tail -1",
    "ps aux | grep -v grep | wc -l",
    "ps aux | sort -k3 -nr | head",
    "ps aux | tr -d '|' | head",           # quoted pipe is not a stage break
    "ps aux | head -3 | cut -c1-20 | column -t",
])
def test_genuine_diagnostics_are_still_silent(run):
    assert _is_diagnostic_print(run)


@pytest.mark.parametrize("run", [
    "lsof 2>/dev/null | wc -l",            # only 2>&1 and >&2 are accepted now
    "lsof &>/dev/null | wc -l",
    "lsof | wc -l > /dev/null.log",        # d_devnull_prefix
    "lsof | wc -l >/dev/null2",
    "lsof | wc -l > /dev/nullx",
    "lsof | wc -l > /dev/null/x",
    "lsof | wc -l > ./dev/null",
    "lsof | wc -l > \"/dev/null\"",
    "lsof | wc -l >| out.txt",
    "lsof | wc -l >& out.txt",
    "lsof | wc -l &> out.txt",
    "lsof | wc -l 2>&1x",
    "lsof | grep LISTEN",                  # last-stage grep is a check, not a filter
    "lsof -i :8080 | grep LISTEN",
    "ps aux | grep foo <<EOF",
    "ps aux | head < file",
    "ps aux | head (x)",
    "ps aux | tr -d \"a",                  # unbalanced quote
    "ps aux | head -n $(id -u)",
])
def test_redirect_and_shape_edge_cases_are_not_a_diagnostic_print(run):
    assert not _is_diagnostic_print(run)


def test_devnull_prefix_step_is_reported():
    assert len(_d3(_job("ubuntu-latest", "lsof | wc -l > /dev/null.log"))) == 1


def test_lsof_readiness_check_is_reported():
    assert len(_d3(_job("ubuntu-latest", "lsof -i :8080 | grep LISTEN"))) == 1


# ---------------------------------------------------------------- 4. robustness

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
def test_malformed_defaults_do_not_crash_and_do_not_change_the_finding(defaults, where):
    wf = ("on: push\n" + (defaults + "\n" if where == "workflow" else "") +
          "jobs:\n  b:\n    runs-on: ubuntu-latest\n" +
          ("    " + defaults + "\n" if where == "job" else "") +
          "    steps:\n      - run: python -m pytest | tail -5\n")
    assert len(_d3(wf)) == 1


def test_blank_step_shell_does_not_crash():
    assert len(_d3("on: push\njobs:\n  b:\n    runs-on: windows-latest\n    steps:\n"
                   "      - shell: ' '\n        run: python -m pytest | tail -5\n")) == 1
