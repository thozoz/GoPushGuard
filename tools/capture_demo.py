#!/usr/bin/env python3
"""Capture real binary output for GoPushGuard terminal demo.

This script builds the GoPushGuard binary into a temporary directory, executes it
over a sequence of demo commands with stdin/stdout piped according to Claude Code's
PreToolUse hook JSON contract, and saves the real captured outputs to
assets/demo-frames.json.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


DEMO_COMMANDS = [
    "git status",
    "git push",
    "git -C . push",
    "git push --force",
]


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    assets_dir = repo_root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    out_file = assets_dir / "demo-frames.json"

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        bin_name = "gopushguard.exe" if sys.platform.startswith("win") else "gopushguard"
        bin_path = tmp_path / bin_name

        # Build the binary
        print(f"Building binary: {bin_path} ...")
        build_cmd = ["go", "build", "-o", str(bin_path), "."]
        build_res = subprocess.run(
            build_cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if build_res.returncode != 0:
            print("Failed to build gopushguard binary:", file=sys.stderr)
            print(build_res.stderr, file=sys.stderr)
            sys.exit(build_res.returncode)

        # Set up isolated audit log and mirror in the temporary directory
        log_path = tmp_path / "audit.jsonl"
        mirror_path = tmp_path / "mirror.sha256"

        run_env = os.environ.copy()
        run_env["GOPUSHGUARD_LOG"] = str(log_path)
        run_env["GOPUSHGUARD_MIRROR"] = str(mirror_path)

        captured_commands = []

        for cmd_str in DEMO_COMMANDS:
            payload = {
                "session_id": "demo-session-capture",
                "transcript_path": "",
                "cwd": str(repo_root),
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {
                    "command": cmd_str,
                },
            }

            payload_json = json.dumps(payload)
            run_res = subprocess.run(
                [str(bin_path)],
                cwd=str(repo_root),
                input=payload_json,
                capture_output=True,
                text=True,
                env=run_env,
            )

            if run_res.returncode != 0:
                print(f"Error running binary for command '{cmd_str}':", file=sys.stderr)
                print(run_res.stderr, file=sys.stderr)
                sys.exit(run_res.returncode)

            raw_stdout = run_res.stdout.strip()
            parsed_out = json.loads(raw_stdout)
            hook_out = parsed_out.get("hookSpecificOutput", {})
            decision = hook_out.get("permissionDecision", "")
            reason = hook_out.get("permissionDecisionReason", "")

            # Compute naive substring match ("git push" in command)
            naive_match = "git push" in cmd_str

            command_record = {
                "command": cmd_str,
                "naive_match": naive_match,
                "raw_stdout": raw_stdout,
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
            captured_commands.append(command_record)

            print(f"Captured: '{cmd_str}' -> {decision} (naive_match: {naive_match})")

        # Validate expected results
        expected = [
            ("git status", "allow", False),
            ("git push", "ask", True),
            ("git -C . push", "ask", False),
            ("git push --force", "ask", True),
        ]
        for (cmd, exp_dec, exp_naive), rec in zip(expected, captured_commands):
            if rec["command"] != cmd or rec["permissionDecision"] != exp_dec or rec["naive_match"] != exp_naive:
                raise ValueError(
                    f"Unexpected capture result for {cmd}: got decision={rec['permissionDecision']}, naive_match={rec['naive_match']}; "
                    f"expected decision={exp_dec}, naive_match={exp_naive}"
                )

        output_data = {
            "generated_by": "tools/capture_demo.py",
            "commands": captured_commands,
        }

        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(output_data, f, indent=2)

        print(f"\nSuccessfully wrote captured frames to {out_file}")


if __name__ == "__main__":
    main()
