"""D3 must read pipefail off the shell line, not only out of the run: body.

Found 2026-10-12 by running deadgate across the author's own repositories: it flagged a
step in agent-graph whose `shell: bash -eo pipefail {0}` line carried a comment explaining
that it was there precisely to stop tee masking the CLI's exit status. A detector that
cannot see the fix it recommends reports the fixed step forever.
"""

import textwrap

import yaml

from deadgate.detectors import scan_workflow

PIPE = 'python -m tool run | tee run.out'


def _d3(workflow: str) -> list:
    doc = yaml.safe_load(textwrap.dedent(workflow))
    return [f for f in scan_workflow(doc) if f.detector == "D3"]


def test_pipefail_on_the_step_shell_line_is_honoured():
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                shell: bash -eo pipefail {{0}}
                run: {PIPE}
        """)


def test_pipefail_in_the_job_defaults_is_honoured():
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            defaults:
              run:
                shell: bash -euo pipefail {{0}}
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_pipefail_in_the_workflow_defaults_is_honoured():
    assert not _d3(f"""
        on: [push]
        defaults:
          run:
            shell: bash -o pipefail -e {{0}}
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_a_bare_bash_shell_line_sets_pipefail():
    """`shell: bash` runs `bash --noprofile --norc -e -o pipefail {0}` (actions/runner
    ScriptHandlerHelpers.cs). 1.0.0 asserted the opposite and flagged safe steps."""
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                shell: bash
                run: {PIPE}
        """)


def test_a_bare_bash_workflow_default_sets_pipefail():
    assert not _d3(f"""
        on: [push]
        defaults:
          run:
            shell: bash
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_an_unspecified_shell_on_linux_still_counts():
    """No shell: line on Linux is `bash -e {0}`, no pipefail: the finding stands."""
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_a_custom_bash_template_without_pipefail_still_counts():
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                shell: bash -l {{0}}
                run: {PIPE}
        """)


def test_explicit_sh_still_counts():
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                shell: sh
                run: {PIPE}
        """)


def test_pwsh_default_on_a_literal_windows_runner_is_not_flagged():
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: windows-2022
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_explicit_bash_on_windows_follows_bash_rules():
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: windows-latest
            steps:
              - name: smoke
                shell: bash
                run: {PIPE}
        """)


def test_a_matrix_windows_runner_runs_pwsh_and_is_not_flagged():
    """1.0.2: runs-on from a matrix whose every value is Windows is resolved (was a known limit)."""
    assert not _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ${{{{ matrix.os }}}}
            strategy:
              matrix:
                os: [windows-2022]
            steps:
              - name: smoke
                run: {PIPE}
        """)


def test_a_step_shell_without_pipefail_is_not_rescued_by_a_job_default_with_it():
    """The step's own shell line wins over the job default, as it does on GitHub."""
    assert _d3(f"""
        on: [push]
        jobs:
          build:
            runs-on: ubuntu-latest
            defaults:
              run:
                shell: bash -eo pipefail {{0}}
            steps:
              - name: smoke
                shell: bash -e {{0}}
                run: {PIPE}
        """)


def test_a_child_bash_c_pipe_is_not_protected_by_the_outer_pipefail():
    """numpy linux.yml custom_checks shape: the outer shell has pipefail, the child does not."""
    assert _d3("""
        on: [push]
        defaults:
          run:
            shell: bash
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: dead code
                run: bash -c "! vulture . --min-confidence 100 | grep 'unreachable'"
        """)


def test_a_child_bash_c_that_sets_pipefail_is_not_flagged():
    assert not _d3("""
        on: [push]
        defaults:
          run:
            shell: bash
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                run: bash -c "set -o pipefail; python -m tool run | tee run.out"
        """)


def test_outer_pipefail_still_protects_plain_pipes_next_to_a_child_shell():
    assert not _d3("""
        on: [push]
        defaults:
          run:
            shell: bash
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - name: smoke
                run: |
                  python -m tool run | tee run.out
                  bash -c "echo ok"
        """)
