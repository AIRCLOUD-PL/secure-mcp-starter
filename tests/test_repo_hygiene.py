"""V021: no invisible or bidi characters in the repository's own text files ("Trojan Source").

A security template must not ship the characters it rejects: they are written as escapes (`\\u202e`) instead.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVISIBLE = {0x061C, 0x00AD, 0x180E, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x206A)}
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".toml", ".txt", ".json", ".sh", ""}


def _tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False)  # noqa: S607
    names = out.stdout.split() if out.returncode == 0 else [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.py")]
    return [ROOT / n for n in names if (ROOT / n).suffix in TEXT_SUFFIXES and (ROOT / n).is_file()]


def test_no_invisible_or_control_characters_in_sources():
    offenders = []
    for path in _tracked_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for no, line in enumerate(text.splitlines(), 1):
            if any(ord(c) in INVISIBLE or (ord(c) < 0x20 and c != "\t") or 0x7F <= ord(c) <= 0x9F for c in line):
                offenders.append(f"{path.relative_to(ROOT)}:{no}")
    assert not offenders, offenders[:10]
