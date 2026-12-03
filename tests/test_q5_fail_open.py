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


def test_cli_dir_without_workflows_still_exit_0(tmp_path):
    assert main([str(tmp_path)]) == 0
