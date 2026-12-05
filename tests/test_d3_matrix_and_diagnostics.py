"""D3 precision for 1.0.2: matrix-resolved Windows runners, and diagnostic-only pipelines.

Both come from hand-labelling the 102 D3 findings deadgate 1.0.1 emits on a 30-repository
pinned corpus (Dec 2026). 42 of the 65 false findings had one of these two shapes and none
of the 37 true ones did. Each skip has a near miss below that must still be reported.
"""

import textwrap

import pytest
import yaml

from deadgate.detectors import _is_diagnostic_print, scan_workflow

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


# ---------------------------------------------------------------- (a) matrix runs-on


def test_numpy_windows_shape_two_windows_runners_is_not_flagged():
    """numpy windows.yml msvc_python_x86_arm64_no_openblas: os is windows-2022 and windows-11-arm."""
    assert not _d3(_matrix_job("os: [windows-2022, windows-11-arm]",
                               run="python -m pip install . -v 2>&1 | tee build.log"))


def test_windows_values_from_include_only_are_resolved():
    assert not _d3(_matrix_job("""
        include:
          - os: windows-latest
            arch: x64
          - os: windows-2022
            arch: x86
        """))


def test_include_without_the_key_extends_windows_legs_and_is_not_flagged():
    assert not _d3(_matrix_job("""
        os: [windows-latest]
        python: ['3.11', '3.12']
        include:
          - python: '3.13'
            experimental: true
        """))


def test_nested_matrix_key_path_is_resolved():
    assert not _d3(_matrix_job("""
        cfg:
          - {os: windows-2022, name: msvc}
          - {os: windows-11-arm, name: arm}
        """, runs_on="${{ matrix.cfg.os }}"))


def test_mixed_windows_and_linux_matrix_is_still_flagged():
    assert _d3(_matrix_job("os: [windows-latest, ubuntu-latest]"))


def test_a_linux_include_entry_keeps_the_finding():
    assert _d3(_matrix_job("""
        os: [windows-latest]
        include:
          - os: ubuntu-latest
        """))


def test_matrix_from_an_expression_is_unresolved_and_still_flagged():
    assert _d3(_matrix_job("os: ${{ fromJSON(inputs.oses) }}"))


def test_whole_matrix_from_an_expression_is_still_flagged():
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ${{{{ matrix.os }}}}
            strategy:
              matrix: ${{{{ fromJSON(needs.plan.outputs.matrix) }}}}
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_a_matrix_value_that_is_itself_an_expression_is_still_flagged():
    assert _d3(_matrix_job("os: [windows-latest, '${{ inputs.runner }}']"))


def test_runs_on_key_missing_from_the_matrix_is_still_flagged():
    assert _d3(_matrix_job("python: ['3.11', '3.12']"))


def test_include_entry_without_the_key_and_no_base_list_is_still_flagged():
    assert _d3(_matrix_job("""
        include:
          - os: windows-latest
          - python: '3.12'
        """))


def test_runs_on_expression_with_more_than_a_matrix_ref_is_still_flagged():
    assert _d3(_matrix_job("os: [windows-latest]",
                           runs_on="${{ matrix.os == 'x' && 'windows-latest' || 'ubuntu-latest' }}"))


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


def test_a_windows_matrix_on_a_different_key_does_not_cover_runs_on():
    assert _d3(_matrix_job("""
        os: [ubuntu-latest]
        target: [windows-latest]
        """))


# ---------------------------------------------------------------- (b) diagnostic prints


DIAGNOSTIC_STEPS = [
    "lsof | wc -l",                                 # microsoft/vscode pr-linux-test.yml
    "df -h . | tail -1",                            # microsoft/vscode chat-perf.yml
    "ps aux --sort=-%mem | head -20",               # huggingface/transformers vllm-ci-caller.yml
    "env | sort",
    "printenv | grep -v TOKEN | sort",
    "free -m | head -2",
]


@pytest.mark.parametrize("run", DIAGNOSTIC_STEPS)
def test_diagnostic_pipeline_printed_to_the_log_is_not_flagged(run):
    assert not _d3(f"""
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
    # 1.0.2 review round 2: not one-line, or not a read-only head, or a redirect other than 2>&1 and >&2
    "fc-cache -f -v 2>&1 | tail -5",                # rebuilds the font cache
    "ulimit -n 65536 | cat",
    "lsof 2>/dev/null | wc -l",
    "lsof &>/dev/null | wc -l",
    "df -h >&3 | tail -1",
    "df -h 1>&2 | tail -1",
    # captured into a variable, an output, the env, or a file
    'OPEN=$(lsof | wc -l)',
    'echo "open=$(lsof | wc -l)" >> "$GITHUB_OUTPUT"',
    'df -h . | tail -1 > disk.txt',
    'env | grep "^GITHUB" >> "/tmp/github_env"',     # pytorch _s390x-build.yml shape
    'ps aux | head -20 >> "$GITHUB_STEP_SUMMARY"',
    'df -h | tee disk.log',
    'df -h | sort -o disk.txt',
    # heads that are real commands, not inspection
    'env FOO=1 make test | tail -5',
    'ls dist/*.whl | head',
    'ls icu-data/tzdata/icunew | tail -1',
    'mytool --version | head -1',
    'python -m pytest | tail -20',
    # a later stage that does work
    'lsof | xargs -n1 echo | wc -l',
    'ps aux | awk \'{system("kill " $2)}\'',
    'ps aux | sed -i s/a/b/ f',
    # backgrounded
    'df -h | tail -1 &',
]


@pytest.mark.parametrize("run", STILL_FLAGGED)
def test_near_miss_is_not_a_diagnostic_print(run):
    assert not _is_diagnostic_print(run)


@pytest.mark.parametrize("run", [
    'env FOO=1 make test | tail -5',
    'ls dist/*.whl | head',
    'mytool --version | head -1',
    'df -h . | tail -1 > disk.txt',
    'echo "open=$(lsof | wc -l)" >> "$GITHUB_OUTPUT"',
])
def test_near_miss_steps_are_still_reported_by_d3(run):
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


def test_a_diagnostic_line_does_not_hide_a_real_pipeline_in_the_same_step():
    found = _d3("""
        on: [push]
        jobs:
          diag:
            runs-on: ubuntu-latest
            steps:
              - name: diagnostics then test
                run: |
                  lsof | wc -l
                  python -m pytest | tee pytest.log
        """)
    assert len(found) == 1
