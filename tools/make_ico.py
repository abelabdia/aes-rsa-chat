"""Packs assets/logo_<n>.png (made by tools/make_logo.ps1) into assets/logo.ico (PNG-compressed entries)."""
import os
import struct

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets")
SIZES = [16, 24, 32, 48, 64, 256]

images = []
for n in SIZES:
    with open(os.path.join(HERE, f"logo_{n}.png"), "rb") as f:
        images.append((n, f.read()))

header = struct.pack("<HHH", 0, 1, len(images))
offset = len(header) + 16 * len(images)
entries, data = b"", b""
for n, png in images:
    dim = 0 if n >= 256 else n                     # 0 means 256 in the ICO format
    entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset + len(data))
    data += png
with open(os.path.join(HERE, "logo.ico"), "wb") as f:
    f.write(header + entries + data)
print("logo.ico:", [n for n, _ in images])
