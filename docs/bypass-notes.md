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

The following patterns are deliberately not caught by this phase:

- `git -C $DIR push` — a non-literal flag value makes token consumption unknowable without
  executing the expansion; the detector reports unknown and fails open.
- `.git/config`-defined aliases (`git p` where `[alias] p = push`) — not read this phase,
  closed by Phase 4 (Stage 3).
- `!` shell aliases — recognised as out of scope and not resolved, closed by Phase 4 (Stage 3).
- A persistent shell's previously-exported env, non-shell callers, and API pushes — the three
  structural limitations no phase closes; Phase 8 states them in the README.
