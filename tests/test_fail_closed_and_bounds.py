"""1.0.3: every file deadgate cannot judge exits 2, and no input can make it hang.

Each case runs the real CLI in a child process with a hard timeout, so a regression shows
up as a failure here instead of a hung suite. Exit 1 means "findings"; the Action lets
exit 1 through when fail-on-findings is false, so a crash that exited 1 was a green job
that scanned nothing.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

GOOD = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"


def _tree(tmp_path, files: dict):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, body in files.items():
        p = wf / name
        if isinstance(body, bytes):
            p.write_bytes(body)
        else:
            p.write_text(body)
    return tmp_path


def _run(path, *args, timeout=30):
    t = time.monotonic()
    p = subprocess.run([sys.executable, "-m", "deadgate.cli", str(path), *args],
                       capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr, time.monotonic() - t


def _assert_exit_2(path, *args):
    rc, out, err, _ = _run(path, *args)
    assert rc == 2, (rc, err[-500:])
    assert "Traceback" not in err, err[-800:]
    return out, err


UNREADABLE = {
    "latin1-comment": b"on: push\n# caf\xe9\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n",
    "xff-in-run": b"on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make \xff | tee x\n",
    "utf16": GOOD.encode("utf-16"),
    "scalar-document": "just a string\n",
    "list-document": "- a\n- b\n",
    "int-document": "5\n",
    "empty-file": "",
    "needs-nested-list": "on: push\njobs:\n  a: {runs-on: x, steps: [{run: make}]}\n  b: {runs-on: x, needs: [a, [1], 5], steps: [{run: make}]}\n",
    "needs-mapping": "on: push\njobs:\n  a: {runs-on: x, steps: [{run: make}]}\n  b: {runs-on: x, needs: {x: 1}, if: always(), steps: [{run: make}]}\n",
    "steps-int": "on: push\njobs:\n  b:\n    runs-on: x\n    steps: 5\n",
    "deep-list": "on: push\njobs: " + "[" * 5000 + "]" * 5000 + "\n",
    "deep-mapping": "on: push\njobs:\n" + "".join("  " * (i + 1) + f"k{i}:\n" for i in range(300)) + "  " * 301 + "x: 1\n",
    "recursive-alias": "on: push\nx: &a [1, *a]\njobs:\n  b: {runs-on: x, steps: [{run: make}]}\n",
    # L2: parseable, but not a workflow GitHub would run
    "jobs-list": "on: push\njobs: [a, b]\n",
    "jobs-string": "on: push\njobs: x\n",
    "steps-string": "on: push\njobs:\n  b:\n    runs-on: x\n    steps: 'make | tee x'\n",
    "steps-mapping": "on: push\njobs:\n  b:\n    runs-on: x\n    steps: {run: make}\n",
    "steps-scalars": "on: push\njobs:\n  b:\n    runs-on: x\n    steps: [5, 'x']\n",
    "job-scalar": "on: push\njobs:\n  b: 5\n",
    "duplicate-job": "on: push\njobs:\n  b:\n    runs-on: x\n    steps: [{run: 'make | tee x'}]\n  b:\n    runs-on: x\n    steps: [{run: make}]\n",
}


@pytest.mark.parametrize("name", sorted(UNREADABLE))
def test_a_file_deadgate_cannot_judge_exits_2_without_a_traceback(tmp_path, name):
    root = _tree(tmp_path, {"good.yml": GOOD, "bad.yml": UNREADABLE[name]})
    _, err = _assert_exit_2(root)
    assert "bad.yml" in err


@pytest.mark.parametrize("name", ["latin1-comment", "scalar-document", "deep-list", "duplicate-job"])
def test_sarif_on_exit_2_is_valid_and_says_the_run_failed(tmp_path, name):
    root = _tree(tmp_path, {"bad.yml": UNREADABLE[name]})
    out = tmp_path / "o.sarif"
    _assert_exit_2(root, "--format", "sarif", "--output", str(out))
    log = json.loads(out.read_text())
    inv = log["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert log["runs"][0]["results"] == []


def test_a_directory_named_like_a_workflow_exits_2(tmp_path):
    root = _tree(tmp_path, {"good.yml": GOOD})
    (root / ".github" / "workflows" / "x.yml").mkdir()
    _assert_exit_2(root)


def test_a_broken_symlink_exits_2(tmp_path):
    root = _tree(tmp_path, {"good.yml": GOOD})
    (root / ".github" / "workflows" / "x.yml").symlink_to(tmp_path / "missing")
    _assert_exit_2(root)


def test_a_symlink_loop_exits_2(tmp_path):
    root = _tree(tmp_path, {"good.yml": GOOD})
    wf = root / ".github" / "workflows"
    (wf / "a.yml").symlink_to(wf / "b.yml")
    (wf / "b.yml").symlink_to(wf / "a.yml")
    _assert_exit_2(root)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_an_unreadable_file_exits_2(tmp_path):
    root = _tree(tmp_path, {"good.yml": GOOD, "x.yml": GOOD})
    p = root / ".github" / "workflows" / "x.yml"
    p.chmod(0)
    try:
        _assert_exit_2(root)
    finally:
        p.chmod(0o644)


def test_an_unwritable_output_file_exits_2(tmp_path):
    root = _tree(tmp_path, {"good.yml": GOOD})
    _assert_exit_2(root, "--output", str(tmp_path / "no" / "such" / "dir" / "o.txt"))


def test_merge_keys_are_not_duplicate_keys(tmp_path):
    body = ("on: push\nx: &base {runs-on: ubuntu-latest}\njobs:\n  b:\n    <<: *base\n"
            "    runs-on: ubuntu-22.04\n    steps: [{run: 'make | tee x'}]\n")
    rc, out, err, _ = _run(_tree(tmp_path, {"a.yml": body}))
    assert rc == 1, err


def test_a_mapping_without_jobs_is_still_not_an_error(tmp_path):
    """Composite action files and other YAML kept under workflows/ have no jobs key."""
    rc, out, err, _ = _run(_tree(tmp_path, {"a.yml": "name: x\nruns:\n  using: composite\n"}))
    assert rc == 0, err


# ---------------------------------------------------------------- bounded time

def _bomb(levels):
    lines = ["a0: &l0 [x,x,x,x,x,x,x,x,x]"]
    for i in range(1, levels + 1):
        lines.append(f"a{i}: &l{i} [" + ",".join([f"*l{i - 1}"] * 9) + "]")
    return ("anchors:\n" + "\n".join("  " + l for l in lines) +
            "\non: push\njobs:\n  k: {runs-on: x, steps: [{run: echo}]}\n"
            f"  j: {{runs-on: x, needs: k, if: always(), env: {{X: *l{levels}}}, "
            "steps: [{run: echo}]}\n")


@pytest.mark.parametrize("levels", [9, 30])
def test_an_alias_bomb_is_refused_quickly(tmp_path, levels):
    root = _tree(tmp_path, {"a.yml": _bomb(levels)})
    rc, out, err, secs = _run(root, timeout=60)
    assert rc == 2, err[-300:]
    assert "expands to more than" in err
    assert secs < 10


def test_a_small_alias_tree_is_still_scanned(tmp_path):
    root = _tree(tmp_path, {"a.yml": _bomb(3).replace("run: echo}]}\n", "run: 'make | tee x'}]}\n")})
    rc, out, err, _ = _run(root)
    assert rc == 1, err


def _run_doc(tmp_path, run):
    body = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: " + json.dumps(run) + "\n"
    return _run(_tree(tmp_path, {"a.yml": body}), timeout=60)


@pytest.mark.parametrize("n", [4000, 50000])
def test_deeply_nested_substitutions_are_refused_quickly(tmp_path, n):
    rc, out, err, secs = _run_doc(tmp_path, "x=" + "$( " * n + "make | head -1" + " )" * n)
    assert rc == 2, err[-300:]
    assert "nested more than" in err
    assert secs < 10


def test_substitutions_nested_a_few_levels_are_still_judged(tmp_path):
    rc, out, err, _ = _run_doc(tmp_path, "x=" + "$( " * 20 + "make | head -1" + " )" * 20 +
                               "\necho $x >> $GITHUB_OUTPUT")
    assert rc == 1, err


@pytest.mark.parametrize("opener", ["echo 'a $('", 'echo "\\$("', 'echo "a $("'])
def test_an_unbalanced_substitution_does_not_swallow_later_lines(tmp_path, opener):
    run = opener + "\n" + "\n".join(f"make{i} | tee x{i}" for i in range(100000))
    rc, out, err, secs = _run_doc(tmp_path, run)
    assert rc == 1, err[-300:]
    assert "1 finding(s)" in out
    assert secs < 20


@pytest.mark.parametrize("run", ["make \\\n" * 100000 + " | tee x", "make |\n" * 100000 + " tee x"],
                         ids=["backslash", "trailing-pipe"])
def test_long_continuations_are_linear(tmp_path, run):
    rc, out, err, secs = _run_doc(tmp_path, run)
    assert rc == 1 and secs < 20, (rc, secs, err[-300:])
