# Tamper-Evident Audit Log & Verification

GoPushGuard records every inspected command and policy decision into a tamper-evident, append-only cryptographic hash chain. This document details the log format, cryptographic hash linkage, verification command, secondary head mirroring, and operating system hardening mechanisms.

---

## 1. Log Location

By default, GoPushGuard writes the audit log to:

```
<working-directory>/.gopushguard/audit.jsonl
```

If no working directory is provided or resolved, it falls back to:

```
<os.TempDir>/gopushguard/audit.jsonl
```

### Environment Override
You can override the audit log path by setting the `GOPUSHGUARD_LOG` environment variable:

```bash
export GOPUSHGUARD_LOG="/var/log/gopushguard/audit.jsonl"
```

> **Note:** `.gopushguard/` is intentionally added to `.gitignore` so local session history is never accidentally committed to git repositories.

---

## 2. Line Format & Fields

Every decision produces exactly one canonical JSON line in `.gopushguard/audit.jsonl`. The fields are serialized in a deterministic, strict order:

| Field Name | Type | Description |
| :--- | :--- | :--- |
| `timestamp` | string | RFC3339 UTC timestamp of the invocation (e.g. `"2026-08-28T12:00:00Z"`). |
| `session_id` | string | Claude Code session identifier passed in hook input. |
| `tool_name` | string | Tool name intercepted (e.g. `"Bash"`). |
| `command` | string | The full intercepted shell command string. |
| `parse_ok` | bool | Whether `mvdan.cc/sh` successfully parsed the command AST. |
| `decision` | string | Decision returned to Claude Code (`"allow"` or `"ask"`). |
| `matched_pattern` | string | AST detection tag (e.g. `"push:direct"`, `"push:chain"`, `"push:alias"`, `"push:protected-branch"`). |
| `severity` | string | Decision severity (`"high"`, `"medium"`, or `""` for harmless commands). |
| `rules` | array of strings | Policy rules triggered (e.g. `["rule:force-push"]`, `["rule:protected-branch"]`). Always encoded as `[]` when empty, never `null`. |
| `prev_hash` | string | 64-character lowercase hex SHA-256 hash of the preceding line (`GenesisHash` for line 1). |
| `this_hash` | string | 64-character lowercase hex SHA-256 hash of this record's canonical payload. |

### Example Record Line
```json
{"timestamp":"2026-08-28T12:00:00Z","session_id":"sess-123","tool_name":"Bash","command":"git push origin main","parse_ok":true,"decision":"ask","matched_pattern":"push:protected-branch","severity":"high","rules":["rule:protected-branch"],"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","this_hash":"a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"}
```

---

## 3. Cryptographic Hash Chain & Genesis Hash

### Hash Definition
The hash of each line is computed using standard SHA-256 (`crypto/sha256`):

$$\text{this\_hash} = \text{SHA256}(\text{Canonical JSON Payload without }\texttt{"this\_hash"})$$

Because `prev_hash` is embedded inside the payload bytes before `this_hash` is calculated, each hash cryptographically signs and binds:
1. All fields of the current record (`command`, `decision`, `severity`, `rules`, etc.).
2. The entire preceding history back to the genesis record.

### Genesis Hash
The first record in an audit log uses the `GenesisHash` constant as its `prev_hash`:

```
0000000000000000000000000000000000000000000000000000000000000000
```
*(64 zeros in lowercase hex)*

A fixed, synthetic 64-zero string is chosen over an empty string (`""`) or null so that genesis is an explicit, verifiable assertion that cannot be confused with a stripped or missing JSON field.

---

## 4. Verification Command (`GoPushGuard verify`)

GoPushGuard provides a built-in verification subcommand to validate audit log integrity:

```bash
# Verify the default log in current workspace
GoPushGuard verify

# Verify an explicit log path
GoPushGuard verify /path/to/.gopushguard/audit.jsonl
```

### Exit Codes
- **`0`**: Log is intact and clean.
- **`1`**: Tampering, corruption, missing log file, or broken chain detected.

### Clean Verification Output
```
Audit Log Verification Report
Log Path:      C:\project\.gopushguard\audit.jsonl
Lines Read:    42
Mirror Path:   C:\Users\username\AppData\Roaming\gopushguard\chain-head.json (checked)
Status:        CLEAN (hash chain intact)
```

### Broken Verification Output (Tampered Mid-File)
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

---

## 5. Chain-Head Mirror (Catching Deletion & Truncation)

Modifying any line in place breaks `this_hash` and `prev_hash` links. However, an attacker who deletes the log file or replaces it with a brand-new chain starting from genesis would produce a valid internal chain.

To prevent silent truncation or restarts, GoPushGuard mirrors the latest `this_hash` and total line count to a **secondary sink** outside the project directory on every append.

### Default Mirror Locations
1. `GOPUSHGUARD_MIRROR` environment variable (if specified).
2. `<UserConfigDir>/gopushguard/chain-head.json` (e.g. `%APPDATA%\gopushguard\chain-head.json` on Windows, `~/.config/gopushguard/chain-head.json` on Linux/macOS).
3. System temporary directory: `<os.TempDir>/gopushguard-mirror/chain-head.json`.

> **Directory Guardrail:** If the mirror path resolves to the same folder as the log file, GoPushGuard automatically falls through to an external folder.

### Mirror State JSON
```json
{
  "head": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "count": 42,
  "updated": "2026-08-28T12:00:00Z"
}
```

When `GoPushGuard verify` runs, it compares the mirror's recorded count and head hash against the log file's tail. If the log has fewer lines than recorded in the mirror, `verify` reports truncation.

---

## 6. Operating System Log Hardening

When an audit log is first created, GoPushGuard attempts to apply OS-level filesystem protections to make the file append-only:

```
┌─────────────────────────────────────────────────────────────┐
│                       audit.Harden()                        │
│             (Single platform-agnostic interface)            │
└──────┬──────────────────────┬──────────────────────┬────────┘
       │                      │                      │
   [//linux]              [//darwin]             [//windows]
  ioctl FS_APPEND_FL    chflags UF_APPEND     icacls /deny (DE,WD)
       │                      │                      │
       └──────────────────────┴──────────────────────┘
                              │
                     [!linux && !darwin && !windows]
                             none (no-op)
```

### Linux (`harden_linux.go`)
- **Mechanism:** Sets the `FS_APPEND_FL` attribute (`0x20`) via `FS_IOC_SETFLAGS` ioctl (identical to `chattr +a`).
- **Real Guarantees & Limits:** Requires `CAP_LINUX_IMMUTABLE` (usually root). Unprivileged hooks running in user space cannot set the attribute; if setting fails, `Applied: false` is recorded in the result and execution continues without failure. Some filesystems (e.g. tmpfs, overlayfs) do not support file flags.

### macOS (`harden_darwin.go`)
- **Mechanism:** Sets the `UF_APPEND` user append-only flag (`0x4`) via `syscall.Chflags` (identical to `chflags uappnd`).
- **Real Guarantees & Limits:** Unprivileged file owners can set `UF_APPEND`. However, the file owner can also clear it at any time using `chflags nouappnd <path>`.

### Windows (`harden_windows.go`)
- **Mechanism:** Applies an Access Control Entry (ACE) using `icacls` denying delete (`DE`) and write-data/overwrite (`WD`) permissions to the current user SID:
  ```cmd
  icacls <path> /deny *<SID>:(DE,WD)
  ```
  Append operations remain permitted because Go's `O_APPEND` requests `FILE_APPEND_DATA` (`0x4`) rather than `FILE_WRITE_DATA`.
- **Real Guarantees & Limits:** The file owner can reset or remove the deny ACE using:
  ```cmd
  icacls <path> /remove:d *<SID>
  ```

### Unsupported Platforms (`harden_other.go`)
- Returns an explicit documented no-op (`Mechanism: "none"`). The cryptographic hash chain and secondary mirror remain fully active.

---

## 7. What This Does and Does Not Promise

### What It Guarantees
- **Tamper Evidence:** Any modification to past command records, decisions, severities, or rule tags breaks the cryptographic hash chain and is immediately identified with exact 1-based line numbers by `GoPushGuard verify`.
- **Truncation Detection:** Deleting the log or truncating history is detected via the independent secondary mirror sink.
- **Fail-Open Hook:** Failures in logging, file locking, mirroring, or OS hardening never block or fail Claude Code commands.

### What It Does Not Promise (Known Threat Boundaries)
- **Root / Administrator Adversary:** A fully privileged local administrator or root process with write access to both the log file and the mirror path can rewrite or delete both sinks.
- **Owner ACE/Flag Removal:** On macOS and Windows, the non-root file owner possesses standard filesystem rights to clear append-only flags or remove deny ACEs.
- **Non-blocking Enforcement:** Log hardening is defense-in-depth to prevent casual or accidental tampering; cryptographic hash verification is the authoritative integrity check.
