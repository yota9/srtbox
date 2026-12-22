"""Git repositories inside the folders a chat may write to. Whoever puts another .git in place of a repository's own decides what
the user's next git command runs. The sandbox keeps every .git where it is, but Seatbelt looks at the name being moved, not at what
is inside: moving the whole repository away and another one in would pass. So the folders that hold one are found here, and the
broker keeps them in place as well."""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from pathlib import Path

logger = logging.getLogger(__name__)
BUDGET = 10.0  # seconds for one folder
LIMIT = 2000  # paths of one folder: they all go into the command's profile
FRESH = 60.0  # seconds; an older list is used once more while a new one is made
WAIT = 5.0  # seconds a command waits for the first list


def _folders(path: str) -> list[os.DirEntry]:
    try:
        with os.scandir(path) as entries:
            return [e for e in entries if e.is_dir(follow_symlinks=False)]
    except OSError:
        return []


def scan(root: Path, budget: float = BUDGET, limit: int = LIMIT) -> tuple[list[str], bool]:
    """(folders that must stay where they are, was everything seen). The nearest to the root come first."""
    top, end, found = str(root), time.monotonic() + budget, {}

    def keep(path: str) -> None:
        while path != top and path.startswith(top + "/"):
            found[path] = None
            path = os.path.dirname(path)

    # A folder of git's own holds submodules' repositories under modules/, at any depth, and one folder per worktree.
    inside = lambda path: ".git" in path.lower().split("/")
    queue = deque([top])
    while queue:
        if time.monotonic() > end or len(found) > limit:
            return list(found)[:limit], False
        path = queue.popleft()
        if inside(path):
            if holds := os.path.isfile(f"{path}/HEAD"):  # of a repository only these two matter; objects/ has thousands
                keep(path)
            queue.extend(e.path for e in _folders(path) if not holds or e.name in ("modules", "worktrees"))
            continue
        if os.path.lexists(f"{path}/.git"):
            keep(path)
        queue.extend(e.path for e in _folders(path))
    return list(found), True


class Repos:
    def __init__(self):
        self._lock, self._done, self._running = threading.Lock(), {}, {}

    def _scan(self, root: Path, ready: threading.Event) -> None:
        try:
            found, complete = scan(root)
            if not complete:
                logger.warning("srtbox: %s is too large to find every git repository in it; %d folders are kept in place", root, len(found))
        except Exception:
            logger.warning("srtbox: could not look for git repositories in %s", root, exc_info=True)
            found = []
        with self._lock:
            self._done[root] = (time.monotonic(), found)
            self._running.pop(root, None)
        ready.set()

    def of(self, roots: list[Path]) -> list[str]:
        """The folders to keep in place under *roots*. Waits a little when a root is new; later the last list serves."""
        waits = []
        with self._lock:
            for root in roots:
                if not root.is_dir():
                    continue
                got = self._done.get(root)
                if (got is None or time.monotonic() - got[0] > FRESH) and root not in self._running:
                    self._running[root] = ready = threading.Event()
                    threading.Thread(target=self._scan, args=(root, ready), name="srtbox-repos", daemon=True).start()
                if got is None:
                    waits.append(self._running[root])
        end = time.monotonic() + WAIT
        for ready in waits:
            ready.wait(max(0.0, end - time.monotonic()))
        with self._lock:
            return list(dict.fromkeys(p for root in roots if root in self._done for p in self._done[root][1]))[:LIMIT]
