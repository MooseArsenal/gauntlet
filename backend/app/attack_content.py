"""Every ATT&CK technique id this product ships hard-coded, and where.

Authored content (inject bank, adversary groups, CTEP library, environment
library, the seed, bundled scenarios, UI examples) names techniques literally.
MITRE revokes and renumbers ids between releases, so the test suite and
``python -m app.attack_sync --check`` both read this list and fail on any id
that is revoked or unknown in the bundled snapshot.
"""
from __future__ import annotations

import re
from pathlib import Path

from .config import BACKEND_DIR, WEB_DIR

_ID = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9.]*\d)")
_SKIP_DIRS = {"__pycache__", "data", "tests", "migrations", ".venv", "venv"}


def _files() -> list[Path]:
    root = BACKEND_DIR.parent
    out: list[Path] = []
    for p in sorted((BACKEND_DIR / "app").rglob("*.py")):
        if not _SKIP_DIRS.intersection(p.relative_to(BACKEND_DIR).parts):
            out.append(p)
    for folder, patterns in ((root / "scenarios", ("*.yaml", "*.yml", "*.json")),
                             (root / "tools" / "examples", ("*.json", "*.yaml", "*.csv")),
                             (WEB_DIR, ("*.js", "*.html"))):
        if folder.is_dir():
            for pat in patterns:
                out.extend(sorted(folder.rglob(pat)))
    return out


def hardcoded_ids() -> dict[str, set[str]]:
    """``{technique id: {relative file, ...}}`` across shipped content."""
    root = BACKEND_DIR.parent
    found: dict[str, set[str]] = {}
    for path in _files():
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for m in _ID.finditer(text):
            found.setdefault(m.group(0), set()).add(path.relative_to(root).as_posix())
    return found
