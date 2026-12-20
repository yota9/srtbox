"""Files in an open folder that are hard links to files outside it.

Seatbelt allows by path, not by file: a second name of ~/.ssh/id_ed25519 inside the project is readable
through the project's grant. Commands cannot make such links to closed files, but one made
earlier stays. Scans run in one background thread and are kept for a while; the panel shows what they found.
"""
from __future__ import annotations

import logging
import os
import stat
import threading
import time
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)

BUDGET = 10.0  # seconds for one folder
MAX_FILES = 500_000
KEEP = 600.0  # a result is good for ten minutes


def scan(root: Path, budget: float = BUDGET, max_files: int = MAX_FILES) -> dict:
    """{"outside": how many files have names outside root, "examples": up to three, "complete": the whole folder was seen}"""
    start, files, seen = time.monotonic(), 0, {}
    for folder, _dirs, names in os.walk(root):  # does not follow links to folders
        for name in names:
            files += 1
            try:
                st = os.lstat(os.path.join(folder, name))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                entry = seen.setdefault((st.st_dev, st.st_ino), [st.st_nlink, 0, os.path.join(folder, name)])
                entry[1] += 1
        if time.monotonic() - start > budget or files > max_files:
            return {"outside": 0, "examples": [], "complete": False}
    # A file whose names are all inside is harmless; one with fewer names here than links has the rest elsewhere.
    outside = [path for links, here, path in seen.values() if here < links]
    return {"outside": len(outside), "examples": sorted(outside)[:3], "complete": True}


class Links:
    def __init__(self, changed: Callable[[str], None]):
        self._changed, self._lock, self._done, self._queue = changed, threading.Lock(), {}, []
        self._wake = threading.Event()
        threading.Thread(target=self._run, name="srtbox-links", daemon=True).start()

    def of(self, path: str) -> dict | None:
        """The last result for *path*, or None while it is being looked at. Only folders in the home folder:
        secrets live there, and system folders are big and full of links among themselves."""
        p = Path(path)
        if p == Path.home() or Path.home() not in p.parents:
            return None
        with self._lock:
            got = self._done.get(path)
            if (got is None or time.monotonic() - got[0] > KEEP) and path not in self._queue:
                self._queue.append(path)
                self._wake.set()
            return got[1] if got else None

    def again(self, path: str) -> None:
        """A folder was just opened: look at it now, not from memory."""
        with self._lock:
            self._done.pop(path, None)
        self.of(path)

    def _run(self) -> None:
        while True:
            self._wake.wait()
            with self._lock:
                if not self._queue:
                    self._wake.clear()
                    continue
                path = self._queue[0]
            try:
                found = scan(Path(path)) if os.path.isdir(path) else {"outside": 0, "examples": [], "complete": True}
            except Exception:
                logger.warning("srtbox: could not look for hard links in %s", path, exc_info=True)
                found = {"outside": 0, "examples": [], "complete": False}
            with self._lock:
                before = self._done.get(path)
                self._done[path] = (time.monotonic(), found)
                self._queue.remove(path)
            if before is None or before[1] != found:
                self._changed("")
