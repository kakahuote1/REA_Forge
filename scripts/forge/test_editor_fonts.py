"""Measure editor labels from the selected local Lite XL font files, without a GUI."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import string
import subprocess

from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[2]
EDITOR = ROOT / "bridge/forge/workbench/lite-xl"
LABELS = (EDITOR / "plugins/forge_editor.lua", ROOT / "scripts/forge/test_editor_layout.lua")


def metrics(directory):
    required = set(string.printable[:95])
    for path in LABELS:
        required.update(char for char in path.read_text(encoding="utf-8") if ord(char) > 127)
    advances, files = {}, {}
    for name in ("FiraSans-Regular.ttf", "NotoSansCJKsc-Regular.otf"):
        path = directory / name
        if not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("expected a bounded local font file")
        with path.open("rb") as stream:
            files[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        with TTFont(path, lazy=True) as font:
            cmap = font.getBestCmap()
            units = font["head"].unitsPerEm
            for char in required:
                code = ord(char)
                glyph = cmap.get(code)
                if code not in advances and glyph and glyph != ".notdef":
                    value = font["hmtx"][glyph][0] / units
                    if math.isfinite(value) and value > 0:
                        advances[code] = value
    missing = sorted(ord(char) for char in required if ord(char) not in advances)
    if missing:
        raise ValueError("missing glyphs: " + ", ".join(f"U+{code:04X}" for code in missing))
    return advances, files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fonts", type=Path, required=True)
    args = parser.parse_args()
    widths, hashes = metrics(args.fonts)
    # Only numeric metrics enter the Lua fixture; no generated Lua or user documents.
    data = "".join(f"{code} {width:.8f}\n" for code, width in sorted(widths.items()))
    fixture = subprocess.run(["texlua", "scripts/forge/test_editor_layout.lua", "--advances"],
                             cwd=ROOT, input=data, text=True, capture_output=True, timeout=10,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if fixture.returncode or "PASS: measured" not in fixture.stdout:
        raise SystemExit((fixture.stdout + fixture.stderr)[-640:] or "layout failed")
    print(json.dumps({"glyphs": len(widths), "non_ascii": sum(code > 127 for code in widths),
                      "font_sha256": hashes, "layout": fixture.stdout.splitlines(),
                      "native_rendering": False}))
