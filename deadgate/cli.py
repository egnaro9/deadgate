"""deadgate: find CI checks that cannot fail."""
from __future__ import annotations

import argparse
import pathlib
import sys

import yaml

from . import sarif as sarif_out
from .detectors import scan_workflow
from .protection import fetch, gh_api, repo_meta, selftest
from .resolve import attribute, resolve, workflow_is_callable, REQUIRED


def workflows(root: pathlib.Path):
    for pat in ("*.yml", "*.yaml"):
        yield from sorted(root.rglob(f".github/workflows/{pat}"))


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with the same key twice.

    GitHub rejects such a workflow. PyYAML keeps the LAST value, so a scan of the parsed
    document would silently judge a different job or step than the one a reader sees.
    Merge keys (`<<: *anchor`) are the documented way to override and are allowed.
    """

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            seen = set()
            for key_node, _ in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    continue
                if isinstance(key_node, yaml.ScalarNode):
                    key = (key_node.tag, key_node.value)
                    if key in seen:
                        raise yaml.constructor.ConstructorError(
                            None, None, f"duplicate key {key_node.value!r}",
                            key_node.start_mark)
                    seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_workflow(raw: bytes):
    """Decode and parse one workflow file. Raises on anything that is not readable YAML."""
    return yaml.load(raw.decode("utf-8"), Loader=_StrictLoader)


def shape_problem(doc) -> str | None:
    """Why this parsed document is not a workflow deadgate can judge, or None.

    Each of these is a file GitHub refuses to run. Scanning it anyway found nothing and
    exited 0, so a broken workflow read as a clean one.
    """
    if doc is None:
        return "the file is empty"
    if not isinstance(doc, dict):
        return f"the top level is a {type(doc).__name__}, not a mapping"
    if "jobs" not in doc:
        return None
    jobs = doc["jobs"]
    if not isinstance(jobs, dict):
        return f"jobs is a {type(jobs).__name__}, not a mapping"
    for name, job in jobs.items():
        if not isinstance(job, dict):
            return f"job {name!r} is a {type(job).__name__}, not a mapping"
        if "steps" in job:
            steps = job["steps"]
            if not isinstance(steps, list):
                return f"steps of job {name!r} is a {type(steps).__name__}, not a list"
            for i, step in enumerate(steps):
                if not isinstance(step, dict):
                    return (f"step {i + 1} of job {name!r} is a {type(step).__name__}, "
                            f"not a mapping")
    return None


def _d5_upstream_context(x, jobs: dict, prot, workflow_callable: bool) -> str:
    """Say whether a failed upstream is still caught by some OTHER required check.

    A D5 job is a required check that reports Success when its upstream fails. Whether that
    lets a broken change MERGE depends on whether anything else that is required fails on
    the same upstream: the upstream itself, or a fan-in that reads its result. The file
    cannot answer that; the required set can, at least for the names it lists.

    The upstream failing is not the same sentence as a guard failing closed on it. Saying
    the upstream "fails closed on a failed" copy of itself is not what the check does.
    """
    required = []
    for other in (x.upstream, *x.guards):
        j = jobs.get(other)
        r = resolve(x.severity, other, j if isinstance(j, dict) else {}, prot, workflow_callable)
        if r.verdict == REQUIRED:
            required.append(other)
    guards_required = [c for c in required if c != x.upstream]
    if not required:
        return (f"; '{x.upstream}' is not attributed to a required check"
                + (", nor is any job that reads its result" if x.guards else ""))
    if x.upstream not in required:
        which = "it fails" if len(guards_required) == 1 else "any of them fails"
        listed = ", ".join(repr(c) for c in guards_required)
        return (f"; NOTE {listed} also required: if {which} closed"
                f" on a failed '{x.upstream}', the merge is still blocked and this is a dead"
                f" check, not a merge hole")
    note = (f"; NOTE '{x.upstream}' is itself required, so a failed '{x.upstream}' blocks"
            f" the merge if that check fails closed")
    if guards_required:
        which = "it fails" if len(guards_required) == 1 else "any of them fails"
        listed = ", ".join(repr(c) for c in guards_required)
        note += (f"; {listed} also required: if {which} closed on a failed '{x.upstream}',"
                 f" the merge is still blocked")
    return note + ", and this is a dead check, not a merge hole"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="deadgate", description=__doc__)
    ap.add_argument("path", nargs="?", default=".", help="repository root")
    ap.add_argument("--quiet", action="store_true", help="only print the summary")
    ap.add_argument("--repo", metavar="OWNER/NAME",
                    help="read which checks the branch requires, via read-only `gh` API "
                         "calls, and report D1 and D5 only when that job is one of them. "
                         "On a repository you do not administer the required set is "
                         "incomplete, so a finding can be reported but never cleared.")
    ap.add_argument("--branch", help="branch to read protection from (default: the repo's default)")
    # `--all` used to hide the LOW tier. It is gone with the tiers: a census of all three
    # strata found LOW at 31.6% false against MEDIUM at 55.6%, so the flag was hiding the
    # BETTER findings and showing the worse ones. It is accepted and ignored so existing
    # invocations do not break.
    ap.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--allow-empty", action="store_true",
                    help="exit 0 instead of 2 when the path holds no workflow files "
                         "(for a scan over many repositories, some without CI)")
    ap.add_argument("--format", choices=("text", "sarif"), default="text",
                    help="report format (default: text). sarif writes a SARIF 2.1.0 log "
                         "carrying exactly the findings text mode prints; the human summary "
                         "then goes to stderr. Exit codes are the same in both formats.")
    ap.add_argument("--output", metavar="FILE",
                    help="write the report to FILE instead of stdout")
    args = ap.parse_args(argv)

    try:
        sink = open(args.output, "w", encoding="utf-8") if args.output else None
    except OSError as exc:
        print(f"cannot write {args.output}: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        return _scan(args, sink)
    except Exception as exc:                            # noqa: BLE001
        # Last line of defence. Anything unexpected is exit 2, never exit 1: 1 means
        # "findings", and the Action lets exit 1 pass when fail-on-findings is false, so
        # a crash reported as 1 was a green job that scanned nothing.
        msg = f"internal error: {exc.__class__.__name__}: {exc}"
        print(f"deadgate: {msg}", file=sys.stderr)
        if args.format == "sarif":
            try:
                if sink is not None:
                    sink.seek(0)
                    sink.truncate()
                log = sarif_out.build(pathlib.Path(args.path), [], {}, {}, msg)
                (sink or sys.stdout).write(sarif_out.dumps(log))
            except Exception:                           # noqa: BLE001
                pass
        return 2
    finally:
        if sink is not None:
            sink.close()


def _scan(args, sink) -> int:
    sarif = args.format == "sarif"
    # In SARIF mode the report stream must hold nothing but the SARIF log, so the
    # human-readable lines move to stderr. In text mode they ARE the report.
    out = sys.stderr if sarif else (sink or sys.stdout)
    root = pathlib.Path(args.path)
    findings = []
    suppressed: dict[str, int] = {}
    texts: dict[str, str] = {}

    def finish(rc: int, error: str | None = None) -> int:
        if sarif:
            log = sarif_out.build(root, findings, texts, suppressed, error)
            (sink or sys.stdout).write(sarif_out.dumps(log))
        return rc

    if not root.is_dir():
        # A mistyped path is not a clean repository: it scanned nothing. Exiting 0
        # here let a CI step pointed at the wrong directory stay green forever.
        msg = f"not a directory: {root}"
        print(msg, file=sys.stderr)
        return finish(2, msg)
    try:
        files = list(workflows(root))
    except OSError as exc:
        msg = f"cannot list {root}/.github/workflows: {exc.__class__.__name__}"
        print(msg, file=sys.stderr)
        return finish(2, msg)
    if not files:
        # Nothing was scanned, so nothing can be reported clean. Exiting 0 here meant
        # a gate pointed at a checkout without .github/workflows (wrong directory,
        # sparse checkout, workflows moved) passed forever, the same fail-open as a
        # missing path. --allow-empty keeps the old answer for callers who want it.
        # SARIF and the Action go through this same path, so they cannot report
        # "clean" either when nothing was read.
        msg = f"no workflow files under {root}/.github/workflows"
        print(msg, file=sys.stderr)
        if args.allow_empty:
            return finish(0)
        return finish(2, msg)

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
            return finish(2, f"GitHub API transport self-test failed: {why}")
        default_branch, admin = repo_meta(args.repo, api)
        branch = args.branch or default_branch
        if not branch:
            print(f"could not read {args.repo} from the GitHub API; is `gh` authenticated?",
                  file=sys.stderr)
            return finish(2, f"could not read {args.repo} from the GitHub API")
        prot = fetch(args.repo, branch, api, admin=admin)
        print(f"branch {branch}: {prot.state}"
              f"{f', {len(prot.required)} required check(s)' if prot.required else ''}"
              f"{'' if prot.complete else ', required set INCOMPLETE (no admin)'}"
              f"{f' [{prot.detail}]' if prot.detail else ''}\n", file=out)

    # `suppressed` is per detector, so a D5 suppressed for want of evidence is not counted
    # as a D1.
    for f in files:
        # Refuse to report a clean result for a file we could not read, decode, parse or
        # analyse. A failure counted as "no findings" is the exact defect this tool exists
        # to find, and an exception that escaped here used to exit 1 ("findings") with a
        # traceback. Every one of these is exit 2, with no partial results: the SARIF log
        # says the run failed instead.
        try:
            raw = f.read_bytes()
            text = raw.decode("utf-8")
            doc = load_workflow(raw)
            problem = shape_problem(doc)
            if problem:
                raise ValueError(problem)
            file_findings = scan_workflow(doc, base=root)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError, TypeError,
                AttributeError, KeyError, IndexError, RecursionError, MemoryError) as exc:
            detail = str(exc).splitlines()[0][:200] if str(exc) else ""
            msg = f"UNREADABLE {f}: {exc.__class__.__name__}" + (f": {detail}" if detail else "")
            print(msg, file=sys.stderr)
            findings.clear()
            suppressed.clear()
            return finish(2, msg)
        texts[str(f)] = text
        jobs_by_file[str(f)] = (doc or {}).get("jobs") or {}
        if workflow_is_callable(doc):
            callable_files.add(str(f))
        for x in file_findings:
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
            #
            # D5 makes the same kind of claim (a skipped REQUIRED check reports success) and
            # is gated on the same evidence.
            gated = x.detector in ("D1", "D5")
            if gated and prot is None:
                suppressed[x.detector] = suppressed.get(x.detector, 0) + 1
                continue
            if prot is not None:
                job = ((doc or {}).get("jobs") or {}).get(x.job)
                # resolve() still runs, but only to ATTRIBUTE the job to a required
                # check. It no longer moves a severity, because there is no longer a
                # severity to move.
                r = resolve(x.severity, x.job, job if isinstance(job, dict) else {}, prot,
                            str(f) in callable_files)
                why = f"{r.verdict}: {r.why}"
                if gated and r.verdict != REQUIRED:
                    suppressed[x.detector] = suppressed.get(x.detector, 0) + 1
                    continue
                if x.detector == "D5":
                    why += _d5_upstream_context(x, (doc or {}).get("jobs") or {}, prot,
                                                str(f) in callable_files)
            findings.append((f, x, why))

    if not args.quiet and not sarif:
        for f, x, why in findings:
            rel = f.relative_to(root) if f.is_relative_to(root) else f
            print(f"[{x.detector}] {rel}::{x.job}  {x.title}", file=out)
            print(f"        {x.detail}", file=out)
            if why:
                print(f"        branch:  {why}", file=out)
            print(f"        repro: {x.repro}\n", file=out)

    tail = ""
    if suppressed:
        counts = " and ".join(f"{n} {d}" for d, n in sorted(suppressed.items()))
        tail = f", {counts} finding(s) not attributable to a required check"
    print(f"{len(files)} workflow file(s), {len(findings)} finding(s){tail}", file=out)

    if prot is not None and prot.required:
        att = attribute(prot, jobs_by_file, frozenset(callable_files))
        print(f"required checks: {len(att.attributed)}/{len(att.required)} attributed to a job "
              f"in this repository", file=out)
        if att.unattributed:
            # Printed because a broken name derivation shows up here as a number instead of
            # as silently cleared findings. Third-party checks land here legitimately.
            print(f"  unattributed: {', '.join(att.unattributed[:8])}"
                  f"{' ...' if len(att.unattributed) > 8 else ''}", file=out)
        if att.undecidable_jobs:
            print(f"  jobs whose check name could not be derived: {len(att.undecidable_jobs)}",
                  file=out)
        if att.suspicious:
            print("  WARNING: no required check matched any job here. Either every gate is "
                  "external, or the name derivation is broken. Do not read the severities "
                  "above as resolved.", file=out)
    return finish(1 if findings else 0)


if __name__ == "__main__":
    raise SystemExit(main())
