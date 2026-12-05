"""D3 correctness for 1.0.2: no new silences.

1.0.2 does not skip diagnostic pipelines, and does not resolve a matrix runs-on as
Windows. The only behaviour that changes from 1.0.1 is findings 1.0.1 missed or a
crash 1.0.1 hit: an explicit pwsh shell on a Linux or macOS runner, a runs-on list
that names Linux or macOS alongside a windows substring, and malformed defaults.
"""

import textwrap

import pytest
import yaml

from deadgate.detectors import scan_workflow

PIPE = "python -m tool run | tee run.out"


def _d3(workflow: str) -> list:
    doc = yaml.safe_load(textwrap.dedent(workflow))
    return [f for f in scan_workflow(doc) if f.detector == "D3"]


def _matrix_job(matrix: str, runs_on: str = "${{ matrix.os }}", extra: str = "", run: str = PIPE) -> str:
    return f"""
        on: [push]
        {extra}
        jobs:
          build:
            runs-on: {runs_on}
            strategy:
              matrix:
{textwrap.indent(textwrap.dedent(matrix).strip(), " " * 16)}
            steps:
              - name: smoke
                run: {run}
        """


# A matrix runs-on is not resolved, so every one of these is flagged, as in 1.0.1.

def test_an_all_windows_matrix_is_still_flagged():
    assert _d3(_matrix_job("os: [windows-2022, windows-11-arm]"))
    assert _d3(_matrix_job("include:\n                  - os: windows-latest"))


def test_mixed_windows_and_linux_matrix_is_still_flagged():
    assert _d3(_matrix_job("os: [windows-latest, ubuntu-latest]"))


def test_explicit_bash_on_a_windows_matrix_follows_bash_rules():
    """shell: bash has pipefail; shell: sh on the same matrix does not, so it is flagged."""
    step_bash = _matrix_job("os: [windows-latest]", extra="defaults:\n          run:\n            shell: bash")
    assert not _d3(step_bash)
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ${{{{ matrix.os }}}}
            strategy:
              matrix:
                os: [windows-latest]
            steps:
              - name: smoke
                shell: sh
                run: {PIPE}
        """)


# Diagnostic pipelines are reported. 1.0.2 adds no skip for them.

DIAGNOSTIC_STEPS = [
    "lsof | wc -l",
    "df -h . | tail -1",
    "fc-cache -f -v 2>&1 | tail -5",
    "ps aux --sort=-%mem | head -20",
    'echo "=== top ===" && ps aux | head -20',
    "env | sort",
    "printenv | grep -v TOKEN | sort",
    "free -m | head -2",
    "lsof 2>/dev/null | wc -l",
    "nproc | tr -d ' '",
]


@pytest.mark.parametrize("run", DIAGNOSTIC_STEPS)
def test_a_diagnostic_pipeline_is_flagged(run):
    assert _d3(f"""
        on: [push]
        jobs:
          diag:
            runs-on: ubuntu-latest
            steps:
              - name: diagnostics
                run: |
                  {run}
        """)


STILL_FLAGGED = [
    'OPEN=$(lsof | wc -l)',
    'echo "open=$(lsof | wc -l)" >> "$GITHUB_OUTPUT"',
    'df -h . | tail -1 > disk.txt',
    'env | grep "^GITHUB" >> "/tmp/github_env"',
    'ps aux | head -20 >> "$GITHUB_STEP_SUMMARY"',
    'df -h | tee disk.log',
    'df -h | sort -o disk.txt',
    'env FOO=1 make test | tail -5',
    'ls dist/*.whl | head',
    'mytool --version | head -1',
    'python -m pytest | tail -20',
    'lsof | xargs -n1 echo | wc -l',
    'ps aux | awk \'{system("kill " $2)}\'',
    'ps aux | sed -i s/a/b/ f',
    'df -h | tail -1 &',
    'df -h | tail -1 & python -m pytest | tail -5',
    'ps aux | sort -uo f',
    'ps aux | sed -Ei s/a/b/ f',
    'lsof -i :8080 | grep LISTEN',
    'lsof | wc -l > /dev/null.log',
]


@pytest.mark.parametrize("run", STILL_FLAGGED)
def test_near_miss_and_reviewer_shapes_are_still_reported(run):
    assert _d3(f"""
        on: [push]
        jobs:
          diag:
            runs-on: ubuntu-latest
            steps:
              - name: diagnostics
                run: |
                  {run}
        """)
