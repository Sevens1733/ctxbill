"""Render docs/demo.gif from real ctxbill output (Pillow only, no VHS needed).

Usage: PYTHONPATH=src python docs/make_demo_gif.py
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).parent.parent
CMD = "uvx ctxbill examples/demo-repo"
BG, FG, DIM = (13, 17, 23), (230, 237, 243), (139, 148, 158)
GREEN, RED, AMBER, BLUE = (63, 185, 80), (248, 81, 73), (210, 153, 34), (88, 166, 255)
W, LH, PAD = 1180, 26, 28


def font(size=17, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size)


def color(line: str):
    if "CRITICAL" in line or "Grade D" in line:
        return RED
    if "HIGH" in line or "CONTRADICTIONS" in line:
        return AMBER
    if "█" in line:
        return BLUE
    if line.startswith(("ctxbill", "  TOKEN", "  FINDINGS", "  DUPLICATED")):
        return FG
    return DIM


def frame(lines: list[str], typed: int) -> Image.Image:
    h = PAD * 2 + LH * (len(lines) + 2)
    img = Image.new("RGB", (W, h), BG)
    d = ImageDraw.Draw(img)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([PAD + i * 24, 14, PAD + i * 24 + 13, 27], fill=c)
    y = PAD + 18
    d.text((PAD, y), "$ ", font=font(bold=True), fill=GREEN)
    d.text((PAD + 22, y), CMD[:typed], font=font(), fill=FG)
    if typed < len(CMD):
        x = PAD + 22 + d.textlength(CMD[:typed], font=font())
        d.rectangle([x + 2, y + 2, x + 11, y + 20], fill=FG)
    y += LH + 8
    for line in lines:
        d.text((PAD, y), line, font=font(bold=line.startswith("  Grade")), fill=color(line))
        y += LH
    return img


def main() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "ctxbill.cli", "examples/demo-repo", "--fail-on", "never"],
        cwd=ROOT, capture_output=True, text=True, check=True).stdout.rstrip("\n")
    lines = out.splitlines()
    frames, durations = [], []
    for n in range(0, len(CMD) + 1, 3):          # typing
        frames.append(frame([], n)); durations.append(45)
    frames.append(frame([], len(CMD))); durations.append(350)
    for n in range(1, len(lines) + 1, 2):        # output reveal
        frames.append(frame(lines[:n], len(CMD))); durations.append(90)
    frames.append(frame(lines, len(CMD))); durations.append(4200)  # hold
    # Pad all frames to final height so the window does not jump.
    H = max(f.height for f in frames)
    frames = [f if f.height == H else _pad(f, H) for f in frames]
    frames[0].save(ROOT / "docs" / "demo.gif", save_all=True,
                   append_images=frames[1:], duration=durations, loop=0)
    frames[-1].save(ROOT / "docs" / "demo.png")
    print("wrote docs/demo.gif + docs/demo.png")


def _pad(img: Image.Image, h: int) -> Image.Image:
    canvas = Image.new("RGB", (W, h), BG)
    canvas.paste(img, (0, 0))
    return canvas


if __name__ == "__main__":
    main()
