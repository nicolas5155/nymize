#!/usr/bin/env python3
"""Draws the nymize app and menu bar icons as PNG files (no dependencies).

The app icon is a rounded square with three lines of "text", the middle one
blacked out like a redaction. The menu bar icon is the same motif in black
on transparent, drawn as a macOS template image (the system tints it).

Run from anywhere: python3 apps/desktop/icons/gen.py
"""

import math
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SS = 4  # supersampling per axis


def png(path, w, h, pixels):
    """pixels: list of rows of (r, g, b, a) tuples, 0..255."""
    raw = b"".join(b"\0" + bytes(c for px in row for c in px) for row in pixels)

    def chunk(kind, data):
        c = struct.pack(">I", len(data)) + kind + data
        return c + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 9)))
        f.write(chunk(b"IEND", b""))


def rounded_box(x, y, x0, y0, x1, y1, r):
    """Signed distance to a rounded rectangle (negative inside)."""
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    hx, hy = (x1 - x0) / 2 - r, (y1 - y0) / 2 - r
    dx, dy = abs(x - cx) - hx, abs(y - cy) - hy
    out = math.hypot(max(dx, 0), max(dy, 0))
    return out + min(max(dx, dy), 0) - r


def render(size, shade):
    """shade(x, y) in unit coordinates -> (r, g, b, a) floats 0..1."""
    rows = []
    for py in range(size):
        row = []
        for px in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(SS):
                for sx in range(SS):
                    x = (px + (sx + 0.5) / SS) / size
                    y = (py + (sy + 0.5) / SS) / size
                    r, g, b, a = shade(x, y)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            n = SS * SS
            a = acc[3] / n
            if a > 0:
                rgb = [acc[i] / acc[3] for i in range(3)]
            else:
                rgb = [0, 0, 0]
            row.append(tuple(round(min(max(c, 0), 1) * 255) for c in (*rgb, a)))
        rows.append(row)
    return rows


# Lines of "text": (x0, x1, y) in unit coordinates; the middle one redacted.
LINES = [(0.24, 0.76, 0.33), (0.24, 0.62, 0.50), (0.24, 0.70, 0.67)]
REDACTED = 1


def app_shade(x, y):
    # macOS icon grid: the body fills ~80% of the canvas.
    if rounded_box(x, y, 0.1, 0.1, 0.9, 0.9, 0.18) > 0:
        return (0, 0, 0, 0)
    t = y  # vertical gradient, indigo to deep blue
    bg = (0.26 - 0.10 * t, 0.29 - 0.12 * t, 0.62 - 0.18 * t)
    for i, (x0, x1, ly) in enumerate(LINES):
        if i == REDACTED:
            if rounded_box(x, y, x0, ly - 0.055, x1, ly + 0.055, 0.03) <= 0:
                return (0.05, 0.06, 0.12, 1)
        elif rounded_box(x, y, x0, ly - 0.022, x1, ly + 0.022, 0.022) <= 0:
            return (0.92, 0.94, 1.0, 1)
    return (*bg, 1)


def tray_shade(x, y):
    # Template image: only alpha matters. Outline plus the lines.
    d = rounded_box(x, y, 0.08, 0.12, 0.92, 0.88, 0.16)
    if -0.075 <= d <= 0:
        return (0, 0, 0, 1)
    for i, (x0, x1, ly) in enumerate(LINES):
        if i == REDACTED:
            if rounded_box(x, y, x0, ly - 0.075, x1, ly + 0.075, 0.03) <= 0:
                return (0, 0, 0, 1)
        elif rounded_box(x, y, x0, ly - 0.035, x1, ly + 0.035, 0.035) <= 0:
            return (0, 0, 0, 1)
    return (0, 0, 0, 0)


def main():
    for name, size in [
        ("32x32.png", 32),
        ("128x128.png", 128),
        ("128x128@2x.png", 256),
        ("icon.png", 512),
    ]:
        png(os.path.join(HERE, name), size, size, render(size, app_shade))
    # 22 pt menu bar icon at 2x.
    png(os.path.join(HERE, "tray.png"), 44, 44, render(44, tray_shade))


if __name__ == "__main__":
    main()
