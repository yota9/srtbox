"""What a running process of the chat has printed so far, for the panel. Only the user sees it."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

from agent.redaction.exact_stream import ExactValueStreamScrubber
from utils.text import strip_ansi

MAX_BYTES = 200_000
# How Hermes ends a background job's command: where it writes, then the exit code. The last match is Hermes' own.
_LOG = re.compile(r".* > ('[^']*'|\S+) 2>&1; rc=\$\?; ", re.S)


def log_of(command: str, folder: Path) -> str:
    """The name of the file in *folder* where a background job started by *command* writes; empty when there is none."""
    path = Path(m[1].strip("'")) if (m := _LOG.match(command)) else None
    return path.name if path is not None and path.parent == folder and re.fullmatch(r"hermes_bg_[\w.-]+\.log", path.name) else ""


def _end(folder: Path, name: str, size: int) -> tuple[bytes, os.stat_result]:
    """The last *size* bytes of a file. The folder belongs to the sandbox: no link is followed, in any part of the path, and
    nothing but a plain file is read. Raises OSError."""
    fd = os.open(os.path.join(os.path.realpath(folder.parent), folder.name, name), os.O_RDONLY | os.O_NOFOLLOW_ANY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a plain file")
        return os.pread(fd, size, max(0, info.st_size - size)), info
    finally:
        os.close(fd)


def exists(folder: Path, name: str) -> bool:
    return os.path.lexists(folder / name)


def exit_code(folder: Path, name: str) -> str | None:
    """How a background job ended: Hermes' wrapper leaves the code beside the log. None while it runs, or when it was killed."""
    try:
        return str(int(_end(folder, name.removesuffix(".log") + ".exit", 16)[0]))
    except (OSError, ValueError):
        return None


def tail(folder: Path, name: str) -> tuple[str, str]:
    """(the end of the file, a mark that changes with it). Raises OSError."""
    raw, info = _end(folder, name, MAX_BYTES)
    scrubber = ExactValueStreamScrubber()
    text = raw.decode("utf-8", "replace")
    text = scrubber.feed(text) + scrubber.flush()
    if info.st_size > MAX_BYTES:  # from a whole line on: the cut may have gone through a character or a secret
        text = "…\n" + text.partition("\n")[2] if "\n" in text else text
    return text, f"{info.st_size}:{info.st_mtime_ns}"


def captured(collector: Any) -> tuple[str, str]:
    """The same for a command Hermes waits for: what it keeps for the model, the beginning and the end, secrets masked.
    Nothing is asked of it before the first output: rendering then would let Hermes' own first line through as the command's."""
    total = collector.total_chars
    return (collector.render(final=False) if total else ""), str(total)


def screen(text: str) -> str:
    """As a terminal would leave it: no colour codes, and of a progress line that rewrites itself only the last state."""
    lines = strip_ansi(text).replace("\r\n", "\n").split("\n")
    return "\n".join(line.rstrip("\r").rpartition("\r")[2] for line in lines)
