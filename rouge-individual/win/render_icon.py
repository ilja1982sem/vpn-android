"""Render the existing Rouge mark, with optical correction for small Windows icons.

Requires Inkscape and Pillow. Run from any directory with Python 3.
Only the 256px resource uses PNG; smaller frames use 32-bit BGRA + AND
mask as recommended by the Windows application icon design guide.
"""
import io
import struct
import subprocess
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent
SIZES = (16, 20, 24, 28, 32, 36, 40, 48, 56, 60, 64, 72, 80, 96, 128, 256)


def dib(image):
    n = image.width
    # Positive doubled height covers the bottom-up color bitmap and the AND mask.
    header = struct.pack("<IiiHHIIiiII", 40, n, 2 * n, 1, 32, 0, 0, 0, 0, 0, 0)
    rgba = image.tobytes()
    row = ((n + 31) // 32) * 4
    color = bytearray(n * n * 4)
    mask = bytearray(n * row)
    for y in range(n):
        for x in range(n):
            src = ((n - 1 - y) * n + x) * 4
            r, g, b, a = rgba[src:src + 4]
            dest = (y * n + x) * 4
            color[dest:dest + 4] = bytes((b, g, r, a)) if a else b"\0" * 4
            if a == 0:
                mask[y * row + x // 8] |= 0x80 >> (x % 8)
    return header + color + mask


def render():
    artwork = (ROOT / "rouge-icon.svg").read_text(encoding="utf-8")
    frames = []
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        for n in SIZES:
            # At tray scale the original stroke is too thin. Preserve the mark,
            # close its bowl and make the small-size stroke optically stronger.
            svg = artwork.replace('stroke-width="9.5"', 'stroke-width="11.5"') if n <= 24 else artwork
            src = work / "icon.svg"
            src.write_text(svg, encoding="utf-8")
            png = work / "icon.png"
            subprocess.run(["inkscape", str(src), f"--export-width={n * 8}", f"--export-filename={png}"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with Image.open(png) as raw:
                image = raw.convert("RGBA").resize((n, n), Image.Resampling.LANCZOS)
            if n == 256:
                output = io.BytesIO()
                image.save(output, format="PNG", optimize=True)
                payload = output.getvalue()
            else:
                payload = dib(image)
            frames.append((n, payload))
    offset = 6 + 16 * len(frames)
    result = struct.pack("<HHH", 0, 1, len(frames))
    for n, payload in frames:
        result += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(payload), offset)
        offset += len(payload)
    result += b"".join(payload for _, payload in frames)
    for target in (ROOT / "rouge.ico", ROOT / "installer" / "rouge.ico"):
        target.write_bytes(result)


if __name__ == "__main__":
    render()
