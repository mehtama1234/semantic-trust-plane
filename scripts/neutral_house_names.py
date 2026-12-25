"""Use neutral house names in place of the private UI package's name. Repeatable.

    python scripts/neutral_house_names.py            rename files and update every tracked text file
    python scripts/neutral_house_names.py --check    change nothing; exit 1 if anything is out of date

Renames (the text that points at the package):
  npm dependency "@mehtama1234/signal-desk-ui": "file:../signal-desk-ui"
                     -> "house-ui": "file:../house-ui"  (an npm alias; imports use house-ui)
  docs/assets/signal-desk-ui-*.js|css -> docs/assets/house-ui-*.js|css  (the built site's package chunk)
The sibling folder the web app reads is now ../../house-ui. web/vite.config.ts finds the package's main
stylesheet through its exports map (edited by hand).
Text inside this script is skipped so it can keep the old names it looks for.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELF = "scripts/neutral_house_names.py"

MOVES: list[tuple[str, str]] = []
MOVE_DIRS: list[tuple[str, str]] = []
MOVE_GLOB = re.compile(r"^(docs/assets)/signal-desk-ui-([\w.-]+)$")

TEXT = [
    ("@mehtama1234/signal-desk-ui", "house-ui"),
    ("../../signal-desk-ui", "../../house-ui"),
    ("../signal-desk-ui", "../house-ui"),
    ("signal-desk-ui.css", "house-kit.css"),
    ("signal-desk-app", "house-app"),
    ("signal-desk-v0.5", "house-ui-v0.5"),
    ("signal-desk-boards", "house-boards"),
    ("signal-desk-ui", "house-ui"),
    ("ui/signal-desk.", "ui/house-ui."),
    ("signal-desk.css", "house-ui.css"),
    ("signal-desk.js", "house-ui.js"),
    ("signal-desk-", "house-"),
    ("/signal-desk", "/house-desk"),
    ("signal-desk", "house-desk"),
]


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [f for f in out.decode().split("\0") if f]


def planned_moves(files: list[str]) -> list[tuple[str, str]]:
    moves = [(a, b) for a, b in MOVES if a in files]
    for f in files:
        for a, b in MOVE_DIRS:
            if f.startswith(a):
                moves.append((f, b + f[len(a):]))
        m = MOVE_GLOB.match(f)
        if m:
            moves.append((f, f"{m.group(1)}/house-ui-{m.group(2)}"))
    return moves


def neutral(text: str) -> str:
    for old, new in TEXT:
        text = text.replace(old, new)
    return text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    files = tracked()
    moves = planned_moves(files)
    stale = [f"move {x} -> {y}" for x, y in moves]
    if not a.check:
        for x, y in moves:
            (ROOT / y).parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "mv", x, y], cwd=ROOT, check=True)
        files = tracked()
    for rel in files:
        if rel == SELF:
            continue
        p = ROOT / rel
        try:
            old = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        new = neutral(old)
        if new != old:
            stale.append(rel)
            if not a.check:
                p.write_text(new, encoding="utf-8", newline="")
    if a.check:
        if stale:
            print(f"[FAIL] {len(stale)} item(s) still use the old name; run {SELF}")
            return 1
        print("[OK] no tracked file or path uses the old package name")
    else:
        print(f"moved {len(moves)} file(s); updated {len(stale) - len(moves)} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
