"""Record the finding sets an installed deadgate release produces for tests/data/review_cases.json.

    python -m venv v102 && v102/bin/pip install deadgate==1.0.2
    v102/bin/python bench/review_cases_baseline.py tests/data/review_cases_v102.json

Each case maps to its findings as [detector, job, title, detail] lists, or null when that
release raised on it. tests/test_d3_no_recall_loss.py checks the current build against it.
"""
import importlib.metadata
import json
import pathlib
import sys

import yaml

from deadgate.detectors import scan_workflow

here = pathlib.Path(__file__).resolve().parent.parent
cases = json.loads((here / "tests" / "data" / "review_cases.json").read_text())
out = {"version": importlib.metadata.version("deadgate"), "cases": {}}
for case in cases:
    try:
        found = [[f.detector, f.job, f.title, f.detail] for f in scan_workflow(yaml.safe_load(case["yaml"]))]
    except Exception:
        found = None
    out["cases"][case["id"]] = found
pathlib.Path(sys.argv[1]).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
print(out["version"], len(out["cases"]), "cases")
