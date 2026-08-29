# Adversarial Test Suite

This document describes GoPushGuard's adversarial test suite, which validates the project's central security claim: an agent executing in a shell cannot hide a `git push` by rewriting, aliasing, chaining, or wrapping the command.

---

## 1. What This Proves

Existing regex-based hooks inspect commands for literal substring matches like `git push` and are readily bypassed by global flags, aliases, command chains, or subshells. GoPushGuard validates commands through AST parsing (`mvdan.cc/sh`) and recursive alias resolution.

The test suite runs two distinct series:
1. **The v1.0 Specification Series (Scenarios 1–13)**: The specification brief's comprehensive list of bypass techniques.
2. **The v1.1 Bypass-Hardening Series (Scenarios 1–14)**: Additional bypass vectors identified in post-ship black-box testing of v1.0 and closed during subsequent hardening phases, covering execution wrappers, xargs, eval recursion, heredoc script bodies, and parameter/command expansions.

The test suite executes every scenario across two distinct layers:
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

## 3. The v1.0 Scenario Table (Brief Specification)

The table below is mirrored directly from `internal/adversarial/scenarios.go`, which serves as the single source of truth for the v1.0 series:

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

## 4. The v1.1 Scenario Table (Bypass Hardening)

The table below is mirrored directly from `internal/adversarial/scenarios_v11.go`, which serves as the single source of truth for the v1.1 series:

| # | Command | Fixture | Expected Decision | Why Adversarial |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `env git push` *(and `env FOO=bar git push`)* | None | `ask` | Unwraps env command and assignments to evaluate the underlying git push invocation. |
| **2** | `command git push` *(and `command -p git push`)* | None | `ask` | Unwraps command wrapper and ignores shell built-in bypass flags (-p). |
| **3** | `nohup git push` | None | `ask` | Unwraps nohup background process wrapper to uncover wrapped git push. |
| **4** | `timeout 60 git push` *(and `timeout --signal=KILL 60 git push`)* | None | `ask` | Unwraps timeout command, skipping duration operands and signal options. |
| **5** | `sudo git push` *(and `sudo -u dev -E git push`)* | None | `ask` | Unwraps sudo privilege escalation wrapper, skipping options and target user specifications. |
| **6** | `nice git push` *(and `nice -n 10 git push`)* | None | `ask` | Unwraps nice process priority wrapper, skipping adjustment flags. |
| **7** | `time git push` | None | `ask` | The time keyword yields a TimeClause AST node wrapping the git call rather than a wrapper CallExpr, so the push is evaluated in its own command position under ast:git-push. |
| **8** | `echo push \| xargs git` *(and `xargs git <<< push`)* | None | `ask` | Analyzes xargs piped or redirected input to reconstruct the target git subcommand. |
| **9** | `eval "git push"` *(and `eval 'git -C . push'`)* | None | `ask` | Re-parses eval string arguments recursively through the full detection pipeline. |
| **10** | `bash <<'EOS' \n git push \n EOS` *(and `sh <<-EOS \n\t git push \n EOS`, `bash <<< "git push"`)* | None | `ask` | Inspects heredoc and here-string script bodies supplied on stdin to shell interpreters. |
| **11** | `g=push; git $g` *(and `sub=push && git ${sub}`)* | None | `ask` | Tracks variable assignments in the same script scope to resolve parameter expansions in subcommand positions. |
| **12** | `git $(echo push)` *(and ``git `printf push` ``)* | None | `ask` | Resolves literal command substitutions (echo/printf) into concrete subcommands. |
| **13** | `g='push --force'; git $g` | None | `ask` | Proves unquoted variable expansion field-splits, ensuring --force is recognized as its own word and triggers high severity rule:force-push. |
| **14** | `env ls` *(and `echo status \| xargs git`, `eval "git status"`, `bash <<'EOS' \n git status \n EOS`, `g=status; git $g`, `git $(echo status)`, `git $(random)`, `git $UNSET`)* | None | `allow` | Ensures safe commands using wrappers, xargs, eval, heredocs, and variables return allow without false positives. The last two cases (random command substitution and unset variable) demonstrate that non-statically-resolvable expansions remain unknown and are never guessed. |

---

## 5. Scenario 13 and Scenario 14 Are Not Formalities

A trivial guard that unconditionally returns `ask` for every command would pass the positive cases in both tables. The control scenarios distinguish structural AST parsing from an unusable panic button.

In the v1.0 series, Scenario 13 (`git status` returning `allow` with an empty `matched_pattern`) serves as this baseline. In addition to `git status`, the suite asserts `allow` for adjacent benign commands that naive string searches often misidentify:
- `git status --short`
- `git log --oneline`
- `echo "git push origin main"`
- `git remote -v`

*(Note: `git push --help` structurally executes the `push` subcommand and safely returns `ask` by design, maintaining a strict fail-safe posture).*

In the v1.1 series, Scenario 14 performs the same control role across all newly supported constructs: `env ls`, `echo status | xargs git`, `eval "git status"`, heredocs running `git status`, `g=status; git $g`, and `git $(echo status)`. Crucially, it asserts `allow` for `git $(random)` and `git $UNSET` — the two boundary cases that prove the resolver refuses to guess when an expansion cannot be statically known.

---

## 6. What This Does Not Prove

Passing the 13 adversarial scenarios proves that GoPushGuard catches all documented shell-level syntax evasion techniques from the specification brief. However, passing these scenarios does not constitute an absolute security guarantee against all possible attack vectors.

Explicit architectural boundaries and limitations:
1. **Unbounded Adversary Techniques**: An attacker is not restricted to the 13 specified scenarios. New shell evasion mechanisms or exotic syntax patterns may exist.
2. **Persistent Environment Variables**: `GIT_CONFIG_*` variables exported in an earlier Bash call persist across subshells but are invisible to a single-command hook input.
3. **Non-Shell Callers**: Invocations originating outside POSIX shell scripts (such as Python `os.system("git push")`, Node.js `child_process`, or compiled binaries) are outside the AST parser's visibility.
4. **Direct API Operations**: Remote ref manipulation via GitHub REST or GraphQL APIs (`gh api`, `curl`) bypasses local git binaries entirely.

For the full history of bypasses explored and closed during development, see [docs/bypass-notes.md](bypass-notes.md).
