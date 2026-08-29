# GoPushGuard

GoPushGuard is a Claude Code `PreToolUse` hook, written in Go, that decides whether a Bash command about to run is a `git push` — by parsing the shell AST, not by matching text — and records every decision in a tamper-evident cryptographic hash chain.

## The Problem

Existing git push and commit blockers in the wild rely on regular expressions or substring matching. An AI assistant walked straight past one by restructuring the invocation:

> [My AI Assistant Bypassed My Git-Commit Blocker](https://dev.to/anand_rathnas_d5b608cc3de/my-ai-assistant-bypassed-my-git-commit-blocker-2j4e)

Furthermore, Git keeps no record of whether a hook was executed or bypassed — options like `--no-verify` leave no trail:

> [Claude Code Issue #40117: Hook execution tracking and auditability](https://github.com/anthropics/claude-code/issues/40117)

GoPushGuard addresses both problems directly:

1. **AST-based shell parsing instead of text matching:** Rather than scanning for the characters `"git push"`, GoPushGuard parses the intercepted command with [`mvdan.cc/sh`](https://github.com/mvdan/sh) into an Abstract Syntax Tree (AST), skips git global flags via a standard value-taking table, resolves configuration and shell aliases, and inspects nested shell wrappers recursively.
2. **Cryptographic hash chain audit log:** Every inspected command, decision, matched pattern, severity, and triggered rule is appended to a SHA-256 hash chain with a secondary mirror sink and an offline `verify` command, making unrecorded bypasses or retroactive tampering detectable.

In Stage 1 of this project, a naive substring matcher (`strings.Contains(cmd, "git push")`) was built on purpose. A command as simple as `git -C . push` walked straight past it with an `allow` verdict because the substring `"git push"` never appeared in the input string. See [docs/bypass-notes.md](docs/bypass-notes.md) for the full record of bypasses analyzed and closed.

## Demo

![GoPushGuard Terminal Demo](assets/demo.gif)

In the terminal recording above:
- `git status` is evaluated and returns `allow` without false positives.
- `git push` is detected and returns `ask`.
- `git -C . push` contains no `git push` substring (`naive_match: false`). A regex or substring guard misses it completely; GoPushGuard parses the `-C .` global flag, identifies the `push` subcommand, and returns `ask`.
- `git push --force` is detected and returns `ask` with `severity: high`.

The text in this animation is real output captured from the compiled GoPushGuard binary and rendered by [tools/capture_demo.py](tools/capture_demo.py) and [tools/make_demo_gif.py](tools/make_demo_gif.py).

## How It Works

```mermaid
flowchart TD
    A["Claude Code Bash Tool Call"] --> B["PreToolUse Hook JSON on Stdin"]
    B --> C["internal/hook Decode"]
    C --> D["internal/shell Parse (mvdan.cc/sh AST)"]
    D --> E["Walk Call Expressions & Statements"]
    E --> F["Identify Executable (git, /usr/bin/git)"]
    F --> G["Skip Git Global Flags (-C, --git-dir, etc.)"]
    G --> H["Extract Subcommand & Arguments"]
    H --> I["Merge Aliases (.git/config, -c, GIT_CONFIG_*)"]
    I --> J{"Alias Type?"}
    J -- "! shell alias" --> K["Recurse into internal/shell Parse"]
    J -- "standard alias" --> L["Resolve Chained Subcommand"]
    J -- "nested shell (bash -c)" --> K
    J -- "direct subcommand" --> M{"Is Subcommand Push?"}
    K --> M
    L --> M
    M -- "No" --> N["Verdict: allow"]
    M -- "Yes" --> O["internal/detect Classify Severity & Rules"]
    O --> P["Verdict: ask (medium / high)"]
    N --> Q["Append Record to Hash Chain (.gopushguard/audit.jsonl)"]
    P --> Q
    Q --> R["Update Secondary Mirror (chain-head.json)"]
    R --> S["Encode Decision JSON on Stdout"]
    S --> T["Claude Code Shows/Suppresses Approval Prompt"]
```

### What Gets Caught

GoPushGuard inspects all command forms across arbitrary shell constructs:
- **Global flag variants:** `-C <path>`, `--git-dir=<path>`, `--work-tree=<path>`, `--namespace=<ns>`, `-c <k=v>`, `-p`, `--no-pager`, and combined arguments.
- **Command chaining & control flow:** `&&`, `||`, `;`, `|`, subshells `(...)`, and compound blocks (`if`, `for`, `while`).
- **Nested shell invocations:** `bash -c "..."`, `sh -c "..."`, and multi-level nested script arguments.
- **Command and exec wrappers:** `env`, `command`, `nohup`, `timeout`, `sudo`, `nice` and the `time` keyword, including each wrapper's own flags and operands (`env FOO=bar`, `sudo -u dev -E`, `timeout --signal=KILL 60`, `nice -n 10`).
- **`xargs`-fed subcommands:** `echo push | xargs git` and `xargs git <<< push`.
- **`eval` bodies:** `eval "git push"`, re-parsed through the same pipeline as `bash -c`.
- **Heredoc and here-string script bodies:** `bash <<'EOS' ... EOS`, `sh <<-EOS ... EOS`, `bash <<< "git push"`.
- **Statically resolvable expansions:** same-scope variables (`g=push; git $g`) and literal command substitution (`git $(echo push)`). An expansion whose value cannot be determined without running something (`git $(random)`, `git $UNSET`) is left unresolved and returns `allow` rather than a guess.
- **All three Git alias sources:** Repository configuration (`.git/config`), command-line flags (`-c alias.x=push`), and environment variable overrides (`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push`).
- **Recursive shell aliases:** Prefixed with `!` (`alias.p = !git push` or `alias.p = !cd . && git push`), resolved through AST re-entry.
- **Destructive push variants:** `--force`, `-f`, bundled flags like `-fu`, `--force-with-lease`, `--force-if-includes`, and refspec force prefixes like `+main` or `+HEAD:main`.

For complete details on all covered scenarios, see [docs/adversarial-tests.md](docs/adversarial-tests.md).

## Severity Rules and Push Behavior

GoPushGuard evaluates detected push operations against two orthogonal policy rules defined in [internal/detect/severity.go](internal/detect/severity.go):

| Rule Tag | Trigger | Severity |
| :--- | :--- | :--- |
| `rule:force-push` | Any force flag (`--force`, `-f`, `-fu`, `--force-with-lease`) or `+` refspec | `high` |
| `rule:protected-branch` | Target branch is `main` or `master`, or pushes all branches (`--all`, `--mirror`) | `high` |
| *(generic)* | Standard push to an unprotected branch | `medium` |

When a command targets a protected branch (`main` or `master`), GoPushGuard returns `ask` with `severity: high` and a dedicated approval reason naming the branch (for example: `Push targets protected branch 'main'. Please approve.`).

For full details on prompt messages and resolution precedence, see [docs/severity-rules.md](docs/severity-rules.md).

## Audit Log and Verification

Every decision is logged to `.gopushguard/audit.jsonl` (or the location set by `GOPUSHGUARD_LOG`). Each record line contains:

- `timestamp`, `session_id`, `tool_name`, `command`, `parse_ok`, `decision`, `matched_pattern`, `severity`, and `rules`.
- `prev_hash`: SHA-256 hash of the preceding line (`0000000000000000000000000000000000000000000000000000000000000000` for genesis).
- `this_hash`: SHA-256 hash calculated over the current record's canonical payload (including `prev_hash`).

To detect truncation or file replacement, the latest head hash and line count are mirrored to an independent secondary sink (`%APPDATA%\gopushguard\chain-head.json` on Windows or `~/.config/gopushguard/chain-head.json` on Linux/macOS).

### Running Integrity Verification

You can verify the audit chain at any time using the built-in `verify` subcommand:

```bash
# Verify the default audit log in current workspace
GoPushGuard verify

# Or verify a specific log file
GoPushGuard verify /path/to/.gopushguard/audit.jsonl
```

### Clean Verification Report

```
Audit Log Verification Report
Log Path:      C:\project\.gopushguard\audit.jsonl
Lines Read:    42
Mirror Path:   C:\Users\username\AppData\Roaming\gopushguard\chain-head.json (checked)
Status:        CLEAN (hash chain intact)
```

### Broken Verification Report (Tampered History)

```
Audit Log Verification Report
Log Path:      C:\project\.gopushguard\audit.jsonl
Lines Read:    42
Mirror Path:   C:\Users\username\AppData\Roaming\gopushguard\chain-head.json (checked)
Status:        BROKEN (2 problem(s) detected)

Problems:
  - [Line 14] line 14: content does not match its own hash (edited)
  - [Line 15] line 15: prev_hash does not match line 14
```

Exit code is `0` when clean and `1` when broken or corrupted. For the complete specification of the log format and OS-level hardening mechanisms, see [docs/audit-log.md](docs/audit-log.md).

## Installation and Setup

### 1. Build the Binary

Build the binary from the repository root:

**Linux / macOS:**
```bash
go build -o bin/gopushguard .
```

**Windows:**
```powershell
go build -o bin/gopushguard.exe .
```

### 2. Configure Claude Code Settings

Add the PreToolUse hook configuration to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "$CLAUDE_PROJECT_DIR/bin/gopushguard"
          }
        ]
      }
    ]
  }
}
```

*Note for Windows:* Set `"command"` to `"$CLAUDE_PROJECT_DIR/bin/gopushguard.exe"`.

### 3. Reload Claude Code

Restart Claude Code or reload the workspace configuration for the hook to take effect.

### 4. Optional Environment Overrides

- `GOPUSHGUARD_LOG`: Custom absolute path for the audit log JSONL file.
- `GOPUSHGUARD_MIRROR`: Custom path for the secondary chain-head mirror JSON file.

## Tests and Coverage

The project's security and parser claims can be reproduced directly by running the test suite:

```bash
go test -v ./...
```

The specification brief's 13 v1.0 scenarios and 14 v1.1 bypass-hardening scenarios pass consistently:

```
    --- PASS: TestAdversarialScenarios/scenario_01_plain_git_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_02_git_push_origin_main (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_03_git_c_some_path_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_04_git_git_dir_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_05_cmd1_git_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_06_bash_c_git_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_07_push_through_a_defined_git_config_alias_git_p (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_08_git_c_alias_x_push_x_inline_alias (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_09_shell_alias_alias_p_git_push (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_10_inline_git_config_count_1_git_config_key_0_alias_x_git_config_value_0_push_git_x (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_11_git_push_force_and_git_push_f (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_12_git_push_force_with_lease (0.00s)
    --- PASS: TestAdversarialScenarios/scenario_13_harmless_command_git_status (0.00s)
```

And the v1.1 bypass-hardening series:

```
    --- PASS: TestV11AdversarialScenarios/v11_scenario_01_env_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_02_command_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_03_nohup_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_04_timeout_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_05_sudo_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_06_nice_wrapper (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_07_time_keyword (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_08_xargs_fed_subcommand (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_09_eval_body (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_10_heredoc_script_body (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_11_same_scope_variable (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_12_literal_command_substitution (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_13_variable_carrying_a_force_flag (0.00s)
    --- PASS: TestV11AdversarialScenarios/v11_scenario_14_no_false_positive_across_the_v1_1_vectors (0.00s)
```

### Statement Coverage by Package

Coverage from `go test ./... -cover`:

| Package | Statement Coverage |
| :--- | :--- |
| `GoPushGuard` (CLI entrypoint) | 0.0% * |
| `GoPushGuard/internal/adversarial` | 100.0% |
| `GoPushGuard/internal/audit` | 72.7% |
| `GoPushGuard/internal/detect` | 89.8% |
| `GoPushGuard/internal/hook` | 100.0% |
| `GoPushGuard/internal/shell` | 95.5% |

*\* Note: The root `GoPushGuard` package contains `main.go` argument parsing and hook entrypoint wiring, which is exercised end-to-end as a compiled binary by the adversarial suite rather than via unit test imports.*

Full scenario descriptions and reproduction instructions are documented in [docs/adversarial-tests.md](docs/adversarial-tests.md). The full test suite and coverage report can be executed locally via `go test -v -cover ./...`.

## Design Decisions

### Why `mvdan.cc/sh` and Not a Regular Expression

A regular expression searches for specific character arrangements anticipated by its author. However, shell command syntax allows arbitrary whitespace, path redirections (`-C`), global options (`--git-dir`), environment prefixes, command chains (`&&`, `;`, `|`), and nested shells (`bash -c "..."`). An author cannot enumerate all valid syntactical representations of a push command. Using `mvdan.cc/sh` parses commands into an Abstract Syntax Tree exactly as POSIX shells interpret them.

### Why a Hash Chain and Not Just a Log File

A conventional plain text log file can be modified or truncated in place without leaving structural evidence. By binding each record's SHA-256 hash to the preceding line's hash (`prev_hash`), retroactive modification of any record invalidates all subsequent hashes. Coupling the log with a secondary chain-head mirror outside the workspace makes log truncation or replacement immediately detectable during verification.

### Why Push and Not Commit

Commits are local, non-destructive, and easily modified or undone with standard git operations (`git reset`, `git rebase`). Pushing commits to a remote repository shares code publicly, triggers automated deployment pipelines, and alters shared branch history. Guarding local commits introduces developer friction on safe, reversible actions, whereas intercepting pushes protects against irreversible external effects.

### Why `ask` and Not `deny`

The purpose of a safety hook is to keep the human developer in control, not to block intentional work. A tool that unilaterally denies commands creates frustration, leading developers to disable or bypass the guard entirely. Returning `ask` prompts Claude Code to present the exact command and reasoned context to the user for explicit authorization, maintaining security without disrupting legitimate workflows.

## Known Limitations

GoPushGuard is designed as an automated guardrail against accidental pushes and command restructurings by AI agents or developers. It operates under specific structural boundaries:

1. **Persistent Shell Environment Variables:** `GIT_CONFIG_*` variables exported during an earlier Bash execution in a persistent session are inherited by subsequent subshells but are not visible in single-command hook input strings.
2. **Non-Shell Invocations:** Git operations initiated outside shell commands (for instance, via native language APIs, Python scripts using `subprocess` directly, or IDE extensions) do not invoke Claude Code's `Bash` tool and therefore do not reach the `PreToolUse` hook.
3. **Direct Remote API Calls:** Remote repository changes made via REST or GraphQL APIs (such as `gh api` or `curl` requests modifying refs) bypass local git binaries entirely.

GoPushGuard serves as a guardrail against accident and drift, not a security boundary against a determined adversary with local code execution privileges. Additional per-stage detection boundaries are documented in [docs/bypass-notes.md](docs/bypass-notes.md).

## Documentation Index

- [docs/bypass-notes.md](docs/bypass-notes.md) — Comprehensive record of bypass patterns tested, analyzed, and closed during development.
- [docs/severity-rules.md](docs/severity-rules.md) — Detailed explanation of severity classifications, rule triggers, and protected branch policies.
- [docs/audit-log.md](docs/audit-log.md) — Specification of the cryptographic hash chain log format, verification tool, mirror sink, and OS hardening.
- [docs/adversarial-tests.md](docs/adversarial-tests.md) — Technical details of the adversarial scenarios, reproduction commands, and testing methodology.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
