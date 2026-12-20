"""Files a terminal command made or changed. The sandbox does not report writes, so after a command the folders the chat may
write are looked through for files changed since it started (or since the last look: a background command writes later)."""
from __future__ import annotations

import os
import time
from pathlib import Path

# Folders whose changes are tools' own bookkeeping, not what the agent made.
SKIP = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
                  ".cache", ".next", ".gradle", ".idea", "DerivedData", ".DS_Store"})
LOOK = 20_000  # entries at most per look: a big project is looked through in part
FOUND = 50
SECONDS = 1.0


def changed(roots: list[Path], since: float, skip: tuple[Path, ...] = ()) -> list[str]:
    """Files under *roots* changed at or after *since*, newest last. Links are not followed."""
    found: list[tuple[float, str]] = []
    seen, stop = 0, time.monotonic() + SECONDS
    stack = [str(r) for r in dict.fromkeys(roots) if r.is_dir()]
    skipped = {str(p) for p in skip}
    while stack and seen < LOOK and time.monotonic() < stop:
        folder = stack.pop()
        try:
            entries = os.scandir(folder)
        except OSError:
            continue
        with entries:
            for e in entries:
                seen += 1
                if e.name in SKIP or e.path in skipped:
                    continue
                try:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False) and (t := e.stat(follow_symlinks=False).st_mtime) >= since:
                        found.append((t, e.path))
                except OSError:
                    continue
    return [p for _, p in sorted(found)[-FOUND:]]
