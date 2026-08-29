# Bypass notes

This file records detection failures found on purpose. Each entry outlives the code that failed,
so deleting a matcher never deletes the lesson it taught.

## Stage 1 — naive substring match

**What the matcher did:** `strings.Contains(cmd, "git push")`. Nothing else. No tokenizing, no
parsing, no understanding of shell syntax.

**The bypass:**

```
git -C . push
```

**Why it works:** `-C <path>` is a git *global* flag. It takes a value and it sits before the
subcommand. The command is still a push in every way that matters — same binary, same subcommand,
same effect on the remote — but the character sequence `git push` never appears in the string, so
a substring test sees nothing.

**The family it belongs to.** This is not one clever trick, it is a whole class:

```
git --git-dir=. push
git -c alias.x=push x
cmd1 && git push
bash -c "git push"
```

A substring matcher fails all of them for the same reason: it reads text, not commands.

**Observed at:** Phase 2 (Stage 1). The guard returned `allow`. That was the expected result at
that phase, not a defect — it is reproduced and pinned by `internal/detect/naive_test.go`.

**Closed by:** Phase 3 (Stage 2), which replaces substring matching with an `mvdan.cc/sh` AST
walk that skips git global flags generically and reads the first positional argument as the
subcommand.

**Status: closed in Phase 3 (Stage 2).** Detection is now an `mvdan.cc/sh` AST walk. Git
global flags are skipped by a generic value-taking table and the first positional argument is
read as the subcommand, so the bypass and its whole family are caught. Verified by
`internal/detect/detect_test.go`, which asserts `ask` for each of: `git -C . push`,
`git -C /some/path push`, `git --git-dir=. push`, `git -c alias.x=push x`, the inline
`GIT_CONFIG_*` alias form, `cmd1 && git push`, and `bash -c "git push"`.

**The lesson, in one sentence:** a regex or substring guard can only refuse the spellings its
author thought of, and there are more spellings than authors.

## Stage 2 — remaining gaps

The following patterns are deliberately not caught by Stage 2:

- `git -C $DIR push` — a non-literal flag value makes token consumption unknowable without
  executing the expansion; the detector reports unknown and fails open.
- `.git/config`-defined aliases (`git p` where `[alias] p = push`) — closed by Phase 4 (Stage 3). Verified by `TestDetectIn_FileAliases` and `TestGitDirAndFileAliases`.
- `!` shell aliases (`git p` where `[alias] p = !git push` or `!cd . && git push`) — closed by Phase 4 (Stage 3). Verified by `TestResolveAlias` and `TestDetectIn_FileAliases` (asserting recursion through AST re-parsing).
- A persistent shell's previously-exported env, non-shell callers, and API pushes — the three
  structural limitations no phase closes; Phase 8 states them in the README.

## Stage 3 — remaining gaps

The following patterns are deliberately not caught by this phase:

- Global and system config (`~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`, `/etc/gitconfig`) are not read; an alias defined only there is not seen.
- `-C dir` / `--git-dir=dir` on the command line does not redirect which config file is read — aliases are taken from the hook's working directory (`cwd`).
- A shell alias with a non-literal expansion (`alias.p = !$MY_PUSH`) is unknowable without executing it, and the detector fails open by design.
- The three structural limitations no phase closes — persistent-shell exported env, non-shell callers, and API pushes (documented in Phase 8 README).

## Stage 4 — remaining gaps

The following patterns are deliberately not caught by this phase:

- A destination that is not literally knowable (`git push origin $BRANCH`) is recorded `medium`; the tool refuses to guess rather than raise a false alarm.
- Protected names are fixed at `main`/`master`; a repository whose trunk is named anything else gets the generic path.
- The branch a bare push lands on is read from `.git/HEAD` in the hook's working directory, so `-C otherrepo push` is classified against the wrong HEAD — the same limitation Phase 4 recorded for config files.
- `push.default` and configured upstream refspecs are not read, so a bare push whose upstream is not the current branch's namesake is classified by HEAD alone.

## Phase 10 (Stage 9) — remaining gaps

The following patterns are deliberately not caught by this phase:

- Parameter expansion resolves only the plain `$name` / `${name}` form against assignments made earlier in the same parsed script. Default-value, length, substring, replacement and indirect forms are refused rather than approximated.
- Command substitution resolves only literal `echo` and `printf` producers, the same bound the xargs path uses. Any other program's output is unknowable without running it.
- A value assigned in an outer script is not visible inside a `bash -c`, `eval` or heredoc body, because each body is parsed as its own script with its own scope.
- Exported environment from a previous shell command, and any expansion depending on it, remains outside the tool's view — the first of the three structural limitations the README states.
- Nesting is bounded: `maxShellDepth` for re-parsed bodies and `maxExpandDepth` for command substitution. A chain deeper than that is allowed rather than analyzed.

Concretely: `git $(random)` and `git $UNSET` return `allow`. An expansion whose value cannot be
determined without running something is left unknown and produces no verdict — the tool never
substitutes a guess for a value it does not have.

## Phase 11 (Stage 10) — regression lock

The bypass vectors discovered in black-box testing of v1.0 and closed during Phase 9 (command and exec wrappers) and Phase 10 (embedded parse and expansion) are now locked as regression tests across both execution layers:

- **14-entry v1.1 scenario table:** `internal/adversarial/scenarios_v11.go` declares the full suite of wrapper, xargs, eval, heredoc, same-scope variable, command substitution, and force-flag expansion cases alongside a multi-command no-false-positive control.
- **Detector layer assertion:** `TestV11AdversarialScenarios` in `internal/adversarial/adversarial_test.go` asserts the complete evidence tuple (`decision`, `matched_pattern`, `severity`, `rules`) for primary commands and all alternative spellings.
- **Compiled binary assertion:** `TestV11AdversarialEndToEnd` in `internal/adversarial/e2e_test.go` executes the compiled `GoPushGuard` binary against realistic `PreToolUse` hook JSON on stdin, verifying stdout responses and tamper-evident audit log records.

A regression in wrapper unwrapping, eval recursion, heredoc parsing, or expansion resolution will fail a dedicated test naming the specific vector.

**Remaining gaps:**
The v1.1 suite locks the vectors that were found and closed. The structural limitations documented from the beginning remain:
- Exported environment variables from earlier commands in a persistent shell session remain invisible to single-command hook input strings.
- Non-shell invocations (Python `subprocess`, Node.js `child_process`, native binaries) do not invoke Claude Code's `Bash` tool and do not reach the hook.
- Direct remote API calls (`gh api`, `curl`) bypass local git execution entirely.


