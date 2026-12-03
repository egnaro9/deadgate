"""deadgate: find CI checks that cannot fail."""
from __future__ import annotations

import argparse
import pathlib
from dataclasses import replace
import sys

import yaml

from .detectors import scan_workflow
from .protection import fetch, gh_api, repo_meta, selftest
from .resolve import attribute, resolve, workflow_is_callable, REQUIRED


def workflows(root: pathlib.Path):
    for pat in ("*.yml", "*.yaml"):
        yield from sorted(root.rglob(f".github/workflows/{pat}"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="deadgate", description=__doc__)
    ap.add_argument("path", nargs="?", default=".", help="repository root")
    ap.add_argument("--quiet", action="store_true", help="only print the summary")
    ap.add_argument("--repo", metavar="OWNER/NAME",
                    help="resolve MEDIUM findings against what the branch actually requires. "
                         "Read-only GitHub API calls via `gh`. On a repository you do not "
                         "administer the required set is incomplete, so findings can only be "
                         "escalated, never cleared.")
    ap.add_argument("--branch", help="branch to read protection from (default: the repo's default)")
    # `--all` used to hide the LOW tier. It is gone with the tiers: a census of all three
    # strata found LOW at 31.6% false against MEDIUM at 55.6%, so the flag was hiding the
    # BETTER findings and showing the worse ones. It is accepted and ignored so existing
    # invocations do not break.
    ap.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--allow-empty", action="store_true",
                    help="exit 0 instead of 2 when the path holds no workflow files "
                         "(for a scan over many repositories, some without CI)")
    args = ap.parse_args(argv)

    root = pathlib.Path(args.path)
    if not root.is_dir():
        # A mistyped path is not a clean repository: it scanned nothing. Exiting 0
        # here let a CI step pointed at the wrong directory stay green forever.
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    files = list(workflows(root))
    if not files:
        # Nothing was scanned, so nothing can be reported clean. Exiting 0 here meant
        # a gate pointed at a checkout without .github/workflows (wrong directory,
        # sparse checkout, workflows moved) passed forever, the same fail-open as a
        # missing path. --allow-empty keeps the old answer for callers who want it.
        print(f"no workflow files under {root}/.github/workflows", file=sys.stderr)
        return 0 if args.allow_empty else 2

    prot = None
    jobs_by_file: dict[str, dict] = {}
    callable_files: set[str] = set()
    if args.repo:
        api = gh_api()
        ok, why = selftest(api)
        if not ok:
            # Refuse rather than report every finding UNREADABLE, which would look like a
            # result about the repository instead of a broken transport.
            print(f"GitHub API transport self-test failed: {why}", file=sys.stderr)
            return 2
        default_branch, admin = repo_meta(args.repo, api)
        branch = args.branch or default_branch
        if not branch:
            print(f"could not read {args.repo} from the GitHub API; is `gh` authenticated?",
                  file=sys.stderr)
            return 2
        prot = fetch(args.repo, branch, api, admin=admin)
        print(f"branch {branch}: {prot.state}"
              f"{f', {len(prot.required)} required check(s)' if prot.required else ''}"
              f"{'' if prot.complete else ', required set INCOMPLETE (no admin)'}"
              f"{f' [{prot.detail}]' if prot.detail else ''}\n")

    findings = []
    suppressed = 0
    for f in files:
        try:
            doc = yaml.safe_load(f.read_text())
        except yaml.YAMLError as exc:
            # Refuse to report a clean result for a file we could not read. A parse
            # failure counted as "no findings" is the exact defect this tool exists to find.
            print(f"UNREADABLE {f}: {exc.__class__.__name__}", file=sys.stderr)
            return 2
        jobs_by_file[str(f)] = (doc or {}).get("jobs") or {}
        if workflow_is_callable(doc):
            callable_files.add(str(f))
        for x in scan_workflow(doc, base=root):
            why = ""
            # D1 is reported ONLY when branch protection confirms the job is a required
            # check. Without that confirmation its claim is not checkable, and measurement
            # says the claim is almost always wrong:
            #
            #   373 findings on a 275-repo corpus
            #   -255  the dependent would be SKIPPED along with its need. GitHub documents
            #         this: "if a job fails or is skipped, all jobs that need it are
            #         skipped unless the jobs use a conditional expression that causes the
            #         job to continue". So the finding's text, "a skipped job reports
            #         Success and X never reads the result", describes a job running
            #         without its dependency. It does not run. What is left is "a skipped
            #         required check counts as success", which needs protection data.
            #   -101  the dependent does run, but it is release_lease, postSlackMessage*,
            #         ci-timing, merge-reports, consolidate-metrics. The reporting and
            #         notifier family, which the D2 census measured at 0 true of 27.
            #    -10  WordPress/gutenberg status checks, known class-7 false positives.
            #   ----
            #     ~7  candidates, and their precision was never established.
            #
            # An uncapped 40-finding sample of the current population labelled ~92% false.
            # D4 was removed for making an unverifiable branch-protection claim; D1 makes
            # the same claim but, unlike D4, the tool can actually check it with --repo.
            # So the claim is gated on its evidence rather than the detector deleted.
            if x.detector == "D1" and prot is None:
                suppressed += 1
                continue
            if prot is not None:
                job = ((doc or {}).get("jobs") or {}).get(x.job)
                # resolve() still runs, but only to ATTRIBUTE the job to a required
                # check. It no longer moves a severity, because there is no longer a
                # severity to move.
                r = resolve(x.severity, x.job, job if isinstance(job, dict) else {}, prot,
                            str(f) in callable_files)
                why = f"{r.verdict}: {r.why}"
                if x.detector == "D1" and r.verdict != REQUIRED:
                    suppressed += 1
                    continue
            findings.append((f, x, why))

    if not args.quiet:
        for f, x, why in findings:
            rel = f.relative_to(root) if f.is_relative_to(root) else f
            print(f"[{x.detector}] {rel}::{x.job}  {x.title}")
            print(f"        {x.detail}")
            if why:
                print(f"        branch:  {why}")
            print(f"        repro: {x.repro}\n")

    tail = f", {suppressed} D1 finding(s) not attributable to a required check" if suppressed else ""
    print(f"{len(files)} workflow file(s), {len(findings)} finding(s){tail}")

    if prot is not None and prot.required:
        att = attribute(prot, jobs_by_file, frozenset(callable_files))
        print(f"required checks: {len(att.attributed)}/{len(att.required)} attributed to a job "
              f"in this repository")
        if att.unattributed:
            # Printed because a broken name derivation shows up here as a number instead of
            # as silently cleared findings. Third-party checks land here legitimately.
            print(f"  unattributed: {', '.join(att.unattributed[:8])}"
                  f"{' ...' if len(att.unattributed) > 8 else ''}")
        if att.undecidable_jobs:
            print(f"  jobs whose check name could not be derived: {len(att.undecidable_jobs)}")
        if att.suspicious:
            print("  WARNING: no required check matched any job here. Either every gate is "
                  "external, or the name derivation is broken. Do not read the severities "
                  "above as resolved.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
