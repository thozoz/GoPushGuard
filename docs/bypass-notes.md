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

**The lesson, in one sentence:** a regex or substring guard can only refuse the spellings its
author thought of, and there are more spellings than authors.
