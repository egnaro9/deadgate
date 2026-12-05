# Changelog

## 1.0.2

Two narrow D3 skips, a handful of cases D3 now reports that it missed, and crash fixes. Two
independent reviews of this release found that every skip which tried to read around the line
(PowerShell commands later in the script, shell groups, redirects, functions) let a real masked
failure through. So both skips now apply to one shape only: **the whole script, after removing
blank lines and comment lines, is exactly one physical line.** Anything else keeps the finding.
The rule is conservative on purpose: a false positive costs a glance, a false negative hides a
failing check.

On the 30-repository pinned corpus 1.0.1 reports 102 D3 findings and 1.0.2 reports 101, all 37
hand-labelled true ones among them. The one finding removed is a numpy `pip install ... | tee`
on an all-Windows matrix. These two skips are close to a no-op on real repositories; they are
here because the shapes are provably safe, not because they move the false rate.

Skips (each applies only when the whole script is one line):
- All-Windows pwsh: a one-line plain pipeline whose last stage is `tee` or `sort`, on a Windows
  runner (literal `runs-on`, or `${{ matrix.<key> }}` where every value the matrix can give that
  key is Windows). The runner exits with `$LASTEXITCODE`, the last native command's code, and
  `Tee-Object` and `Sort-Object` leave it alone (checked with PowerShell 7.4.6). "Plain" means
  none of `$ ( ) { } ; & ` # < >` and no `||`; `2>&1` is allowed. A second command anywhere,
  including one inside `$( )`, `( )`, a script block, `foreach` or a `&` call, or any mention
  of `$LASTEXITCODE`, keeps the finding. A native tail (`findstr`, `head`, `grep`, `tail`) keeps
  it. `findstr` is now also recognised as a masking tail under pwsh.
- Diagnostic print: a one-line pipeline from a read-only inspection head (`lsof`, `df`, `ps`,
  `free`, `nproc`, `uptime`, `vmstat`, bare `env` or `printenv`) through `head`, `tail`, `wc`,
  `sort`, `cut`, `tr` or `column` (and `grep` before the last stage). The only accepted
  redirects are exactly `2>&1` and `>&2`. No substitution, `tee`, `xargs`, `sed`, `awk`, `sort
  -o` (or any option cluster containing `o`), last-stage `grep`, `&`, `;`, `<`, grouping or open
  quote. `ls`, `<tool> --version`, `fc-cache` (rebuilds the font cache) and `ulimit` are not heads.
  In a longer script nothing is skipped, since an enclosing `{ ...; } >> $GITHUB_OUTPUT`,
  `exec >> file`, a function read through `$(fn)`, or a loop redirected after `done` can capture
  the output where a line-by-line reader cannot see it.

Fixed (previously silent, now reported):
- pwsh steps were skipped wholesale in 1.0.1 for a literal Windows `runs-on` and for an explicit
  `shell: pwsh` or `powershell`. The runner exits with the LAST native command's code, so
  `pip install . | tee build.log` followed by `python -m pip list` hid a failed install. Only the
  one-line shape above is skipped now. An explicit `shell: pwsh` on a Linux or macOS runner is
  never skipped, since `tee` and `sort` are native programs there.
- A runs-on list is Windows only when no label names Linux or macOS: `[self-hosted, linux,
  windows-cross-build]` is a Linux runner and 1.0.1 skipped it on the substring "windows".
- `set -o pipefail` is no longer honoured inside a pwsh step (it is not a PowerShell command).
- A `matrix.<key>` runs-on is looked up case-insensitively, as GitHub does. A key spelled in two
  cases, or an `include` entry that spells it differently, is ambiguous and keeps the finding.

Fixed (crashes):
- `defaults: 5`, `defaults: {run: 7}` and a blank or non-string `shell:` no longer crash the scan;
  the file is judged as if the defaults were absent.

Tests: 656, up from 333. `tests/data/review_cases.json` holds every fixture from both
independent reviews with the finding count 1.0.1 gave it; `tests/test_d3_no_recall_loss.py`
asserts 1.0.2 reports at least that many for every case except the eight one-line shapes above,
and that exactly those eight remain.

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
