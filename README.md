# GoPushGuard

GoPushGuard is a guard hook for Claude Code (PreToolUse) that validates shell commands before execution.

## Known bypasses

GoPushGuard's detection limitations and bypasses are intentionally documented and tracked across development phases. See [docs/bypass-notes.md](docs/bypass-notes.md) for details on known bypass patterns and their architectural remediation.

## Hook wiring

### 1. Build the binary

Build the GoPushGuard binary for your platform:

**Linux / macOS:**
```bash
go build -o bin/gopushguard ./...
```

**Windows:**
```powershell
go build -o bin/gopushguard.exe ./...
```

### 2. Configure Claude Code Settings

Register the PreToolUse hook in `.claude/settings.json`:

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

*Note for Windows users:* Replace `"command"` with `"$CLAUDE_PROJECT_DIR/bin/gopushguard.exe"`.

### 3. Reload Claude Code

Claude Code must be restarted (or the configuration reloaded) for the new hook settings to take effect.

### 4. Logging & Diagnostics

By default, GoPushGuard writes an invocation audit log to:
- `<cwd>/.gopushguard/hook.log`

You can override the log file path by setting the `GOPUSHGUARD_LOG` environment variable:
```bash
export GOPUSHGUARD_LOG="/path/to/custom/hook.log"
```
