# Changelog

## 1.0.2

Correctness and robustness for D3. This release adds no new silences: every finding 1.0.1
reported is still reported. A precision skip for diagnostic pipelines and for all-Windows
matrix runners was tried and withdrawn, because each form we tried hid a real masked
failure that a later review produced.

Fixed:
- An explicit `shell: pwsh` or `powershell` on a Linux or macOS runner is now flagged. 1.0.1
  skipped every pwsh step, but `tee` and `sort` are native programs there and mask the
  command in front of them. An explicit pwsh shell on a Windows runner, or on a matrix
  runner that is not proven to be non-Windows, is still skipped, as in 1.0.1.
- A runs-on list is Windows only when no label names Linux or macOS. The list
  `[self-hosted, linux, windows-cross-build]` is a Linux runner, and 1.0.1 skipped it
  because the label contained the substring "windows".
- `defaults: 5`, `defaults: {run: 7}` and a blank or non-string `shell:` no longer crash
  the scan. A non-string shell such as `shell: 5` or `shell: [pwsh]` is still treated as a
  shell line (not pwsh, not bash), so it does not fall through to the Windows default and
  hide the pipeline.

- A falsy non-string step shell (`shell: false`, `0`, `[]`, `{}`) falls through to
  `defaults.run.shell`, as in 1.0.1. 1.0.2 briefly treated those as a shell line, which
  hid a later pipeline when a default `shell: bash` had pipefail and the script then ran
  `set +o pipefail`.
- A whitespace-only `shell:` on a Windows runner crashed 1.0.1 (`shell.split()[0]` on an
  empty string). 1.0.2 treats it like an empty shell, which is 1.0.1's own behaviour for
  `shell: ''`, so the step uses the Windows default (pwsh) and is skipped. A workflow that
  made 1.0.1 crash (exit 2, a failing gate) may now produce no finding and exit 0.
- When D3 reports an explicit `shell: pwsh` or `powershell` step (only on a Linux or macOS
  runner), the fix advice is a PowerShell remedy: check `$LASTEXITCODE` after the command
  in front of the pipe, or do not pipe native output to a native tail. It does not suggest
  `set -o pipefail`.

Unchanged from 1.0.1:
- D3 still skips a step with no shell set on a literal Windows `runs-on`, and a step whose
  shell is pwsh or powershell on a Windows runner. A matrix-driven `runs-on` is still not
  resolved, so those steps are judged as bash.
- There is no diagnostic-pipeline skip.

Tests: 613, up from 333.

## 1.0.1

Precision fix for D3, plus the fail-closed fixes that landed on main after 1.0.0.

Fixed (precision):
- D3 no longer flags a step whose shell is a bare `shell: bash`. The runner expands it to
  `bash --noprofile --norc -e -o pipefail {0}`, so those steps already have pipefail. Only an
  unspecified shell on Linux or macOS is `bash -e {0}`. 1.0.0 had this backwards and flagged
  safe steps. A custom template such as `bash -l {0}` and an explicit `sh` still count as no pipefail.
- D3 does not flag steps that run under `pwsh` or `powershell`, including a literal Windows
  `runs-on` with no shell set, because the runner appends an exit on `$LASTEXITCODE`. A
  matrix-driven `runs-on` is not resolved and is still judged as bash.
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
