"""Q5 fail-open audit regressions for D3 pipefail reading, D1 display names, and the CLI path check."""
import pytest
import yaml
from deadgate.cli import main
from deadgate.detectors import scan_workflow


def d3(run, shell=None):
    step = {"run": run}
    if shell:
        step["shell"] = shell
    return len([f for f in scan_workflow({"on": ["pull_request"], "jobs": {"t": {"steps": [step]}}}) if f.detector == "D3"])


@pytest.mark.parametrize("run", [
    "# TODO: set -o pipefail once flaky tests are fixed\nmake test | tee log.txt",
    'echo "note: we do not set -o pipefail here"\nmake test | tee log.txt',
    "set -o pipefail\nset +o pipefail\nmake test | tee log.txt",
    "make test | tee log.txt\nset -o pipefail\necho done",
    "make test | tee log.txt; [ -f log.txt ] || exit 1",
    'if [ -n "$CI" ]; then make test | tee log.txt; fi',
    "make test | tee log.txt # set -o pipefail",
    "make test | tee log; set -o pipefail",
    "cd src && make test | tee log",
])
def test_masked_pipe_is_reported(run):
    assert d3(run) == 1


@pytest.mark.parametrize("run,shell", [
    ("set -euo pipefail\nmake test | tee log", None),
    ("set -o pipefail; make test | tee log", None),
    ("set -e -o pipefail\nmake test | tee log", None),
    ("make test | tee log", "bash -eo pipefail {0}"),
    ("make test | tee log", "bash --noprofile --norc -eo pipefail {0}"),
    ("make test | tee log", "bash -o pipefail -e {0}"),
    ("make test | tee log || true", None),
    ("if make list | grep -q foo; then echo y; fi", None),
    ("have=$(set -o pipefail; curl -s x | sha256sum | cut -d' ' -f1)\necho $have", None),
    ("set -o pipefail\nset +o pipefail\nset -o pipefail\nmake test | tee log", None),
])
def test_covered_or_intended_pipe_is_quiet(run, shell):
    assert d3(run, shell) == 0


def test_pipefail_word_after_placeholder_is_not_an_option():
    assert d3("make test | tee log.txt", "bash -e {0} # pipefail") == 1
    assert d3("make test | tee log.txt", "bash -e {0}") == 1


BASE = """on: [pull_request]
jobs:
  build:
    if: github.event_name == 'push'
    runs-on: x
    steps: [{run: make}]
  gate:
    needs: [build]
    runs-on: x
    name: NAME
    steps: [{name: STEP, run: echo ok}]
"""


def d1(name="gate", step="s"):
    return len([f for f in scan_workflow(yaml.safe_load(BASE.replace("NAME", name).replace("STEP", step))) if f.detector == "D1"])


def test_d1_display_names_do_not_count_as_reading_result():
    assert d1() == 1
    assert d1(name='"gate (TODO check needs.build.result)"') == 1
    assert d1(step='"report needs.build.result"') == 1


def test_d1_real_read_still_suppresses():
    doc = yaml.safe_load(BASE.replace("NAME", "gate").replace("{name: STEP, run: echo ok}",
                                                               "{run: 'test \"${{ needs.build.result }}\" = success'}"))
    assert not [f for f in scan_workflow(doc) if f.detector == "D1"]


def test_cli_missing_path_is_exit_2(tmp_path, capsys):
    assert main([str(tmp_path / "no-such-dir")]) == 2
    (tmp_path / "f").write_text("x")
    assert main([str(tmp_path / "f")]) == 2


def test_cli_dir_without_workflows_exits_2_unless_allow_empty(tmp_path):
    # v3 (Q5c, D03): exit 0 now needs an explicit --allow-empty; the default is 2.
    assert main([str(tmp_path), "--allow-empty"]) == 0
    assert main([str(tmp_path)]) == 2


# ---- Q5c (v3): D03, nothing scanned is not clean ----

@pytest.mark.parametrize("layout", [
    {},                                              # bare repo dir
    {"README.md": "hi"},                             # D03 as audited
    {".github/CODEOWNERS": "* @x"},                  # .github without workflows
    {".github/workflows/README.md": "docs"},         # workflows dir, no yml
])
def test_cli_no_workflow_files_is_exit_2(tmp_path, layout):
    for rel, body in layout.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body)
    assert main([str(tmp_path)]) == 2
    assert main([str(tmp_path), "--allow-empty"]) == 0


def test_cli_clean_workflow_still_exit_0(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("name: ci\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                               "    steps:\n      - run: make test\n")
    assert main([str(tmp_path)]) == 0
