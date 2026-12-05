# Changelog

## 1.0.3

Fail-closed, bounded and shell-aware. Every step 1.0.2 flagged is still flagged, except
the two kinds documented below under "Findings removed", both false positives. The advice
text for bash and sh steps is unchanged.

Fixed (fail closed):
- Every file deadgate cannot analyse now exits 2 and is named on stderr as
  `UNREADABLE <path>: <reason>`, with no traceback: unreadable files (permissions, a
  directory or broken symlink named like a workflow), bytes that are not UTF-8, YAML that
  does not parse, duplicate keys, an empty file, and shapes GitHub rejects (a top level that
  is not a mapping, `jobs` that is not a mapping, a job that is not a mapping, `steps` that
  is not a list, a step that is not a mapping). Before, several of these raised an uncaught
  exception and exited 1, the "findings" code, or were silently scanned as clean. Any
  other internal error also exits 2, and SARIF mode still writes a log with
  `executionSuccessful: false`.
- The Action fails on exit 2 whatever `fail-on-findings` says, accepts a `path` that starts
  with `-`, treats `allow-empty` without regard to case, and refuses a `sarif-file` that
  contains a line break instead of writing it into `$GITHUB_OUTPUT`.

Fixed (bounded work):
- YAML alias expansion is capped (1,000,000 expanded nodes, nesting 256, no self
  reference). A file over the cap exits 2 at once; 1.0.2 could spend unbounded time
  expanding an alias bomb.
- Command substitution scanning is linear, nesting is capped at 32 and a line may hold at
  most 4,096 substitutions (exit 2 above that). An unclosed `$(` or quote keeps at most 64
  lines joined, so it cannot swallow the rest of the script. Backslash and trailing-pipe
  continuations stay unbounded and are linear.

Fixed (D3 recall, findings added):
- A quoted `|` inside the filter's arguments (`pytest | grep -E "passed|failed"`), `|&`,
  a filter behind `sudo`, `env`, `nice`, `stdbuf`, `time` and similar wrappers
  (`make | sudo tee log`), and `bash -ec "a | b"` are now seen.
- `set -o pipefail` inside a here-doc body or inside a function that is not called no
  longer covers the rest of the script. `set +o pipefail` there still turns it off, so no
  1.0.2 finding is lost.

Fixed (advice):
- pwsh: the 1.0.2 text was wrong. A failed native command never stops a pwsh step; the
  runner exits with the last native exit code, which the native `tee` or `sort` at the end
  of the pipeline replaces. The advice is now `$PSNativeCommandUseErrorActionPreference =
  $true` (PowerShell 7.3 or later), or capture the output, check `$LASTEXITCODE` and exit
  with it, or `Tee-Object` / `Sort-Object` followed by that check. Each was run under real
  pwsh 7.7 with the runner's own wrapper. `Select-Object -First` loses the code and is not
  suggested.
- `shell: cmd` and `shell: python` steps get advice for that shell instead of bash advice.
- `runs-on: {group: ..., labels: ...}` is read through its labels for the Windows checks.
  A group name alone says nothing about the OS.

Findings removed (false positives):
- `shell: Bash` (any case) now counts as bash with pipefail. The runner looks shell names
  up without regard to case, so these steps had pipefail.
- A step with no shell on a `runs-on` mapping whose labels name Windows now uses the
  Windows default (pwsh) and is skipped, as a literal Windows label always was.

Other:
- `deadgate.sandbox` (public API, not used by the CLI, hook or Action) no longer passes
  repository text to `sh -c`. It runs an argv list with no shell, and its docstring now
  states what it does. In 1.0.2 a crafted comparison could run a command.
- The sdist now ships `tests/data`, `corpus`, `bench` and the files the tests read, so the
  suite runs from an unpacked sdist.

Correction to the 1.0.2 entry below (measured again with the 1.0.1 wheel from PyPI):
1.0.1 crashed on `defaults: 5` (AttributeError) and on a whitespace-only `shell:` on a
Windows runner (IndexError). Both crashes exited 1 with a traceback, not 2. `defaults:
{run: 7}` and `shell: 5` did not crash 1.0.1: it scanned them and reported the finding.
The 1.0.2 entry is left as released.

Corpus (30 public repositories, offline, D3 only): 102 D3 findings with 1.0.2, 111 with
1.0.3. All 9 added findings are a quoted `|` in the filter's arguments. No step 1.0.2
flagged is lost. In one step the reported pipeline changed (`lscpu | grep` instead of
`ps aux | head`), because D3 reports one finding per step. No file that 1.0.2 scanned
exits 2 (kubernetes has an empty workflows directory and exits 2 with both versions).

Tests: 889, up from 613.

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
