"""Decisions on disk, one JSON object per line: what was refused, asked, answered, granted and changed, and by whom.

The panel's journals live in memory; after a restart the plugin reads them back from here (`lines`).
It never stops a decision: a write that fails is only logged.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

LIMIT = 5_000_000  # bytes; then the file becomes .1 and a new one starts
_lock = threading.Lock()
_path: Path | None = None


def configure(path: Path | None) -> None:
    global _path
    _path = path


def where() -> Path | None:
    return _path


def record(event: str, chat: str = "", **fields: Any) -> None:
    path = _path
    if path is None:
        return
    line = {"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, "chat": chat,
            **{k: v for k, v in fields.items() if v is not None}}
    try:
        text = json.dumps(line, ensure_ascii=False, default=str)
        with _lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                if path.stat().st_size > LIMIT:
                    os.replace(path, path.with_name(path.name + ".1"))
            except FileNotFoundError:
                pass
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, (text + "\n").encode())
            finally:
                os.close(fd)
    except Exception:
        logger.debug("srtbox: the audit line was not written", exc_info=True)


def lines() -> list[dict]:
    """Every line of the file, the older part first. What cannot be read is skipped."""
    path = _path
    if path is None:
        return []
    out: list[dict] = []
    for part in (path.with_name(path.name + ".1"), path):
        try:
            with open(part, encoding="utf-8", errors="replace") as f:
                for text in f:
                    try:
                        line = json.loads(text)
                    except ValueError:
                        continue
                    if isinstance(line, dict):
                        out.append(line)
        except OSError:
            continue
    return out
