# Changelog

## 1.0.2

Precision fix for D3. Both rules come from hand-labelling the 102 D3 findings 1.0.1 emits on
a 30-repository pinned corpus; together they remove 42 false findings and no true one.

Fixed (precision):
- D3 resolves `runs-on: ${{ matrix.<key> }}`. When every value the matrix can give that key
  (the base list plus every `include` entry that sets it) is a Windows runner and no `shell:`
  is set on the step, job defaults or workflow defaults, the step runs pwsh and is not
  flagged, as 1.0.1 already did for a literal Windows `runs-on`. A matrix with any
  non-Windows value, a value or list built from an expression, or an `include` entry that
  omits the key with no base list keeps the finding.
- D3 does not flag a diagnostic pipeline whose output only reaches the log: the whole
  command is a system-inspection head (`lsof`, `df`, `ps`, `fc-cache`, `free`, `nproc`,
  `uptime`, `vmstat`, `ulimit`, bare `env` or `printenv`) piped through pure filters, with
  no substitution, no `tee`, no `xargs`, no `sed -i`, no `sort -o`, and no redirect other
  than `2>&1`, `>&2` or into /dev/null. `ls` and `<tool> --version` are not included, since
  those are often existence and install checks.

Tests: 378, up from 333.

## 1.0.1

Precision fix for D3, plus the fail-closed fixes that landed on main after 1.0.0.

Fixed (precision):
- D3 no longer flags a step whose shell is a bare `shell: bash`. The runner expands it to
  `bash --noprofile --norc -e -o pipefail {0}`, so those steps already have pipefail. Only an
  unspecified shell on Linux or macOS is `bash -e {0}`. 1.0.0 had this backwards and flagged
  safe steps. A custom template such as `bash -l {0}` and an explicit `sh` still count as no pipefail.
- D3 does not flag steps that run under `pwsh` or `powershell`, including a literal Windows
  `runs-on` with no shell set, because the runner appends an exit on `$LASTEXITCODE`. A
  matrix-driven `runs-on` is not resolved and is still judged as bash (resolved in 1.0.2).
- D3 still flags `bash -c "a | b"` when the child shell does not set pipefail, even if the
  outer shell has it.
- D3 message wording: it said the step's status is the filter's, which is only literally true
  for the last line of a step. It now says the pipeline's status is the filter's and the failure is not seen.

Fixed (fail closed, from PR #2):
- A path that is not a directory exits 2.
- A scan that finds no workflow files exits 2. `--allow-empty` restores exit 0, and the Action
  has an `allow-empty` input that defaults to false.
- D3 no longer treats pipefail in a comment, a string, or a later line as covering the pipe.
- D1 no longer treats a display name that mentions `needs.*.result` as a real read.

Tests: 333, up from 323. CI also runs the composite Action on a runner (action-selftest).

## 1.0.0

D5 detector, SARIF output, a pre-commit hook, and a composite GitHub Action.
