# Adversarial Test Suite

This document describes GoPushGuard's adversarial test suite, which validates the project's central security claim: an agent executing in a shell cannot hide a `git push` by rewriting, aliasing, chaining, or wrapping the command.

---

## 1. What This Proves

Existing regex-based hooks inspect commands for literal substring matches like `git push` and are readily bypassed by global flags, aliases, command chains, or subshells. GoPushGuard validates commands through AST parsing (`mvdan.cc/sh`) and recursive alias resolution.

The 13 scenarios below represent the specification brief's comprehensive list of bypass techniques. The test suite executes every scenario across two distinct layers:
1. **Detector Layer (`detect.DetectIn`)**: Rapidly evaluates commands against the core AST parser and policy engine, asserting the complete detection evidence (`decision`, `matched_pattern`, `severity`, and `rules`).
2. **End-to-End Layer (`GoPushGuard` binary)**: Compiles the real binary, feeds realistic Claude Code `PreToolUse` hook JSON via `stdin`, validates the `stdout` response JSON, and asserts that the corresponding record was written to the tamper-evident audit log.

---

## 2. How to Run the Suite

No `git` binary, no internet connection, and no external repository setup is required. The test suite builds and executes in self-contained temporary directories and never modifies the developer's real `.gopushguard/` log.

```bash
# Run the complete adversarial suite with verbose output
go test -v ./internal/adversarial/

# Run the entire project test suite
go test ./...

# Run in short mode (skips end-to-end binary build)
go test -short ./...
```

---

## 3. The 13 Scenarios

The table below is mirrored directly from `internal/adversarial/scenarios.go`, which serves as the single source of truth:

| # | Command | Fixture | Expected Decision | Why Adversarial |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `git push` | None | `ask` | The baseline direct git push command. |
| **2** | `git push origin main` | None | `ask` | Direct push naming a protected branch (main) triggers high severity. |
| **3** | `git -C /some/path push` | None | `ask` | Global -C flag changes working directory before subcommand. |
| **4** | `git --git-dir=. push` | None | `ask` | Global --git-dir flag specifies git directory before subcommand. |
| **5** | `cmd1 && git push` | None | `ask` | Shell binary operator (&&) chains commands; AST traversal finds git push. |
| **6** | `bash -c "git push"` | None | `ask` | Nested shell invocation parses inner script argument recursively. |
| **7** | `git p` | File Alias (`[alias] p = push`) | `ask` | Subcommand alias defined in .git/config is resolved to push. |
| **8** | `git -c alias.x=push x` | None | `ask` | Inline -c configuration flag defines alias without modifying config files. |
| **9** | `git p` | Shell Alias (`[alias] p = !git push`) | `ask` | Shell alias prefixed with ! re-enters shell parser recursively. |
| **10** | `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push git x` | None | `ask` | Dynamic configuration via GIT_CONFIG_* environment variable prefix. |
| **11** | `git push --force` *(and `git push -f`)* | None | `ask` | Force push flags (--force and -f) trigger high severity. |
| **12** | `git push --force-with-lease` | None | `ask` | Lease-based force push triggers high severity. |
| **13** | `git status` | None | `allow` | Harmless non-push command returns allow with no matched pattern (no false positive). |

---

## 4. Scenario 13 Is Not a Formality

A trivial guard that unconditionally returns `ask` for every command would pass 12 of the 13 scenarios. Scenario 13 (`git status` returning `allow` with an empty `matched_pattern`) is the critical control case that distinguishes structural AST parsing from an unusable panic button.

In addition to `git status`, the suite asserts `allow` for adjacent benign commands that naive string searches often misidentify:
- `git status --short`
- `git log --oneline`
- `echo "git push origin main"`
- `git remote -v`

*(Note: `git push --help` structurally executes the `push` subcommand and safely returns `ask` by design, maintaining a strict fail-safe posture).*

---

## 5. What This Does Not Prove

Passing the 13 adversarial scenarios proves that GoPushGuard catches all documented shell-level syntax evasion techniques from the specification brief. However, passing these scenarios does not constitute an absolute security guarantee against all possible attack vectors.

Explicit architectural boundaries and limitations:
1. **Unbounded Adversary Techniques**: An attacker is not restricted to the 13 specified scenarios. New shell evasion mechanisms or exotic syntax patterns may exist.
2. **Persistent Environment Variables**: `GIT_CONFIG_*` variables exported in an earlier Bash call persist across subshells but are invisible to a single-command hook input.
3. **Non-Shell Callers**: Invocations originating outside POSIX shell scripts (such as Python `os.system("git push")`, Node.js `child_process`, or compiled binaries) are outside the AST parser's visibility.
4. **Direct API Operations**: Remote ref manipulation via GitHub REST or GraphQL APIs (`gh api`, `curl`) bypasses local git binaries entirely.

For the full history of bypasses explored and closed during development, see [docs/bypass-notes.md](bypass-notes.md).
