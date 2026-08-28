#!/usr/bin/env python3
"""Render terminal demo GIF from captured output for GoPushGuard.

This script reads assets/demo-frames.json and renders a clean, authentic terminal
session animation showing how GoPushGuard parses AST and catches bypasses (like
`git -C . push`) that naive substring matchers miss.

No fallback or synthetic transcript is permitted: the script fails loudly if
assets/demo-frames.json is missing.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import List, Tuple

from PIL import Image, ImageDraw, ImageFont


# Terminal color palette
PALETTE = {
    "bg": (24, 24, 37),             # Dark background (#181825)
    "header_bg": (30, 30, 46),      # Slightly lighter header bar (#1e1e2e)
    "header_border": (49, 50, 68),  # Header border (#313244)
    "dot_red": (243, 139, 168),     # Close button (#f38ba8)
    "dot_yellow": (249, 226, 175),  # Minimize button (#f9e2af)
    "dot_green": (166, 227, 161),   # Maximize button (#a6e3a1)
    "title_text": (147, 153, 178),  # Header title (#9399b2)
    "prompt": (137, 180, 250),      # Prompt blue ($) (#89b4fa)
    "cmd": (205, 214, 244),         # Typed command (#cdd6f4)
    "dim": (108, 112, 134),         # Dim comment/annotation (#6c7086)
    "naive_miss": (243, 139, 168),  # Naive bypass miss (#f38ba8)
    "naive_hit": (147, 153, 178),   # Naive match hit (#9399b2)
    "allow": (166, 227, 161),       # Allow green (#a6e3a1)
    "ask": (250, 179, 135),         # Ask amber (#fab387)
    "severity_high": (243, 139, 168), # High severity tag (#f38ba8)
    "cursor": (245, 224, 220),      # Cursor (#f5e0dc)
}


def load_font(size: int = 15) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    font_candidates = [
        "C:/Windows/Fonts/consola.ttf",
        "C:/Windows/Fonts/consolab.ttf",
        "C:/Windows/Fonts/cascadiacode.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFMono-Regular.otf",
    ]
    for candidate in font_candidates:
        if os.path.exists(candidate):
            try:
                return ImageFont.truetype(candidate, size)
            except Exception:
                continue

    print("Warning: No preferred monospace font found, falling back to default font.", file=sys.stderr)
    return ImageFont.load_default()


def render_base_terminal(width: int, height: int, font: ImageFont.ImageFont | ImageFont.FreeTypeFont) -> Image.Image:
    img = Image.new("RGB", (width, height), PALETTE["bg"])
    draw = ImageDraw.Draw(img)

    # Header bar
    header_height = 36
    draw.rectangle([(0, 0), (width, header_height)], fill=PALETTE["header_bg"])
    draw.line([(0, header_height), (width, header_height)], fill=PALETTE["header_border"], width=1)

    # Terminal buttons
    dot_y = 18
    draw.ellipse([(16, dot_y - 5), (26, dot_y + 5)], fill=PALETTE["dot_red"])
    draw.ellipse([(34, dot_y - 5), (44, dot_y + 5)], fill=PALETTE["dot_yellow"])
    draw.ellipse([(52, dot_y - 5), (62, dot_y + 5)], fill=PALETTE["dot_green"])

    # Header title
    title = "GoPushGuard — PreToolUse Hook Decision"
    title_bbox = draw.textbbox((0, 0), title, font=font)
    title_w = title_bbox[2] - title_bbox[0]
    title_x = (width - title_w) // 2
    draw.text((title_x, 10), title, fill=PALETTE["title_text"], font=font)

    return img


def draw_styled_line(
    draw: ImageDraw.Draw,
    x: int,
    y: int,
    segments: List[Tuple[str, str]],
    font: ImageFont.ImageFont | ImageFont.FreeTypeFont,
) -> None:
    cur_x = x
    for text, color_key in segments:
        color = PALETTE.get(color_key, PALETTE["cmd"])
        draw.text((cur_x, y), text, fill=color, font=font)
        bbox = draw.textbbox((cur_x, y), text, font=font)
        cur_x += bbox[2] - bbox[0]


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    capture_file = repo_root / "assets" / "demo-frames.json"
    gif_file = repo_root / "assets" / "demo.gif"

    if not capture_file.exists():
        print(
            f"Error: Capture file '{capture_file}' not found.\n"
            "Please run 'python tools/capture_demo.py' first to generate real capture frames.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        with open(capture_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(
            f"Error: Failed to parse capture file '{capture_file}': {e}\n"
            "Please run 'python tools/capture_demo.py' to regenerate it.",
            file=sys.stderr,
        )
        sys.exit(1)

    commands = data.get("commands", [])
    if not commands:
        print("Error: No commands found in capture file.", file=sys.stderr)
        sys.exit(1)

    font = load_font(size=14)
    width = 760
    line_height = 24
    margin_x = 24
    margin_y = 52

    # Calculate required height
    # 4 commands * (1 prompt + 1 naive annotation + 1 decision line + 1 blank line) = 16 lines
    total_lines = len(commands) * 4 + 1
    height = margin_y + (total_lines * line_height) + 16

    base_frame = render_base_terminal(width, height, font)

    frames: List[Image.Image] = []
    durations: List[int] = []

    # Track finalized lines: each line is list of (text, color_key)
    completed_lines: List[List[Tuple[str, str]]] = []

    def make_frame(active_line: List[Tuple[str, str]] | None = None, show_cursor: bool = False) -> Image.Image:
        img = base_frame.copy()
        draw = ImageDraw.Draw(img)
        cur_y = margin_y
        for line in completed_lines:
            draw_styled_line(draw, margin_x, cur_y, line, font)
            cur_y += line_height

        if active_line:
            draw_styled_line(draw, margin_x, cur_y, active_line, font)
            if show_cursor:
                # Calculate cursor x
                cur_x = margin_x
                for text, _ in active_line:
                    bbox = draw.textbbox((cur_x, cur_y), text, font=font)
                    cur_x += bbox[2] - bbox[0]
                draw.rectangle([(cur_x + 1, cur_y + 2), (cur_x + 9, cur_y + line_height - 6)], fill=PALETTE["cursor"])
        elif show_cursor:
            draw.rectangle([(margin_x + 1, cur_y + 2), (margin_x + 9, cur_y + line_height - 6)], fill=PALETTE["cursor"])

        return img

    # Initial frame
    frames.append(make_frame(show_cursor=True))
    durations.append(400)

    for cmd_idx, item in enumerate(commands):
        cmd_text = item["command"]
        naive_match = item["naive_match"]
        decision = item["permissionDecision"]
        reason = item["permissionDecisionReason"]

        # Typewriter animation for prompt line: "$ <command>"
        prompt_prefix = "$ "
        for i in range(1, len(cmd_text) + 1):
            partial_cmd = cmd_text[:i]
            active = [
                (prompt_prefix, "prompt"),
                (partial_cmd, "cmd"),
            ]
            frames.append(make_frame(active_line=active, show_cursor=True))
            durations.append(45)

        # Full prompt line finalized
        prompt_line = [(prompt_prefix, "prompt"), (cmd_text, "cmd")]
        completed_lines.append(prompt_line)
        frames.append(make_frame())
        durations.append(120)

        # Naive substring annotation line
        if naive_match:
            naive_line = [
                ("  naive substring \"git push\": ", "dim"),
                ("match", "naive_hit"),
            ]
        else:
            if "push" in cmd_text:
                naive_line = [
                    ("  naive substring \"git push\": ", "dim"),
                    ("no match (bypasses naive regex!)", "naive_miss"),
                ]
            else:
                naive_line = [
                    ("  naive substring \"git push\": ", "dim"),
                    ("no match", "dim"),
                ]

        completed_lines.append(naive_line)
        frames.append(make_frame())
        durations.append(280)

        # Decision line
        dec_color = "allow" if decision == "allow" else "ask"
        dec_segments = [
            ("  hook decision: ", "dim"),
            (f"{decision.upper():<5}", dec_color),
        ]
        if "Force push" in reason or "--force" in cmd_text:
            dec_segments.append((" [severity: high]", "severity_high"))
        dec_segments.append((f"  ({reason})", "dim"))

        completed_lines.append(dec_segments)
        frames.append(make_frame())
        durations.append(450)

        # Spacing line between commands
        if cmd_idx < len(commands) - 1:
            completed_lines.append([("", "dim")])
            frames.append(make_frame())
            durations.append(80)

    # Hold the final frame for ~2 seconds
    frames.append(make_frame(show_cursor=True))
    durations.append(2000)

    print(f"Rendering GIF with {len(frames)} frames ...")
    frames[0].save(
        gif_file,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        optimize=True,
        loop=0,
    )

    file_size_bytes = gif_file.stat().st_size
    file_size_kb = file_size_bytes / 1024
    print(f"Generated {gif_file} successfully: {len(frames)} frames, {file_size_kb:.1f} KB ({file_size_bytes} bytes).")


if __name__ == "__main__":
    main()
