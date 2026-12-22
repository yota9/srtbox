"""Starts one srt-broker process and talks to it. Protocol: broker/README.md."""
from __future__ import annotations

import collections
import glob
import itertools
import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
from concurrent.futures import Future
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent  # the plugin; its node_modules hold srt
BROKER_MAIN = ROOT / "broker" / "src" / "main.mjs"
# The plugin answers every question itself, after the wait the user set (or none); the broker's own limit is only a backstop.
_ASK_CEILING = 24 * 3600
_SEND_SECONDS = 15
_PING_SECONDS = 300
_KEEP_VIOLATIONS = 200


class BrokerError(RuntimeError):
    """The broker refused a request or is gone. The command must not run."""


def _node_ok(node: str) -> bool:
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    m = re.match(r"v(\d+)\.(\d+)", out)
    return bool(m) and (int(m[1]), int(m[2])) >= (22, 12)


def find_node(configured: str = "", hermes_root: Path | None = None) -> str | None:
    if configured:
        path = os.path.expanduser(configured)
        return path if _node_ok(path) else None
    bundled = sorted(glob.glob(str((hermes_root or Path.home() / ".hermes") / "tools" / "node-*" / "bin" / "node")), reverse=True)
    for path in [*bundled, shutil.which("node"), "/opt/homebrew/bin/node", "/usr/local/bin/node"]:
        if path and _node_ok(path):
            return path
    return None


class BrokerClient:
    def __init__(self, node: str, log_path: Path, on_ask: Callable[[dict], dict] | None = None,
                 on_violation: Callable[[str, str], None] | None = None, on_connect: Callable[[str], None] | None = None):
        self._on_violation, self._on_connect = on_violation or (lambda line, cmd_id: None), on_connect or (lambda host: None)
        self._on_ask = on_ask or (lambda ask: {"allow": False, "reason": "asking about a site is not available yet"})
        self._ids = itertools.count(1)
        self._waiting: dict[str, Future] = {}
        self._lock = threading.Lock()
        self._violations: collections.OrderedDict[str, list[str]] = collections.OrderedDict()
        self._violation_seen = threading.Condition()
        self._closed = threading.Event()
        self._stopping, self._stopped = threading.Lock(), False
        if not (ROOT / "node_modules" / "@anthropic-ai" / "sandbox-runtime").is_dir():
            raise BrokerError(f"srt is not installed: run ./install.sh or `npm ci` in {ROOT}")
        # A short private directory: macOS limits a socket path to 103 bytes.
        self._dir = tempfile.mkdtemp(prefix="srtb-", dir="/private/tmp")
        env = {k: os.environ[k] for k in ("LANG", "LC_ALL", "USER", "LOGNAME") if k in os.environ}
        env |= {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
        try:
            with open(log_path, "ab") as log:
                self._proc = subprocess.Popen([node, str(BROKER_MAIN), "--socket", f"{self._dir}/s", "--ask-timeout-s", str(_ASK_CEILING)], stdin=subprocess.PIPE,
                                              stdout=subprocess.PIPE, stderr=log, env=env, cwd="/", start_new_session=True)
            ready, _, _ = select.select([self._proc.stdout], [], [], 20)
            if not ready or self._proc.stdout.readline().strip() != b"ready":
                raise BrokerError(f"the sandbox broker did not start, see {log_path}")
            self._sock = socket.socket(socket.AF_UNIX)
            self._sock.settimeout(10)
            self._sock.connect(f"{self._dir}/s")
            # A broker that stops reading would hold a sender forever once the socket's buffer is full; the reader keeps blocking.
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", _SEND_SECONDS, 0))
            self._sock.settimeout(None)
        except BaseException:
            self._stop_process()
            raise
        threading.Thread(target=self._read, name="srtbox-broker-read", daemon=True).start()
        threading.Thread(target=self._ping, name="srtbox-broker-ping", daemon=True).start()

    @property
    def alive(self) -> bool:
        return not self._closed.is_set() and self._proc.poll() is None

    def call(self, op: str, timeout: float = 15, **body: Any) -> dict:
        rid, fut = f"r{next(self._ids)}", Future()
        with self._lock:
            if self._closed.is_set():
                raise BrokerError("the sandbox broker is not running")
            self._waiting[rid] = fut
            try:
                self._sock.sendall(json.dumps({"id": rid, "op": op, **body}).encode() + b"\n")
            except OSError as exc:
                self._waiting.pop(rid, None)
                failed = exc
            else:
                failed = None
        if failed is not None:
            self.close()  # gone or not reading: the next command starts a new one
            raise BrokerError(f"the sandbox broker is gone or does not read: {failed}; it starts anew with the next command") from failed
        try:
            reply = fut.result(timeout)
        except TimeoutError:
            # A broker that is alive but silent would fail every later command too; once it is gone, the next one starts anew.
            logger.warning("srtbox: the sandbox broker did not answer %r in %ss; it is stopped and starts anew with the next command", op, timeout)
            self.close()
            raise BrokerError(f"the sandbox broker did not answer {op!r}; it starts anew with the next command") from None
        finally:
            self._waiting.pop(rid, None)
        if reply.get("ok") is not True:
            raise BrokerError(str(reply.get("error") or f"{op} failed"))
        return reply

    def violations(self, cmd_id: str, wait: float = 0, until: Callable[[str], Any] = bool) -> list[str]:
        """What srt refused this command. File denials arrive through the system log a moment later, hence *wait*:
        at most that many seconds for a line that satisfies *until*."""
        with self._violation_seen:
            if wait:
                self._violation_seen.wait_for(lambda: any(until(v) for v in self._violations.get(cmd_id, ())), wait)
            return list(self._violations.get(cmd_id, ()))

    def close(self) -> None:
        self._closed.set()
        self._stop_process()

    def _stop_process(self) -> None:
        with self._stopping:
            if self._stopped:
                return
            self._stopped = True
            proc = getattr(self, "_proc", None)
            if proc is not None:
                for pipe in (proc.stdin, proc.stdout):
                    try:
                        pipe.close()  # the broker exits when its stdin ends
                    except OSError:
                        pass
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                # srt's `log stream` outlives a broker that was killed or crashed, and keeps a part of a core busy. The broker
                # leads a group of its own with nothing else in it: Hermes starts the commands, not the broker.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:  # nobody is left, as after an ordinary end
                    pass
            sock = getattr(self, "_sock", None)
            if sock is not None:
                sock.close()
            shutil.rmtree(self._dir, ignore_errors=True)

    def _ping(self) -> None:
        while not self._closed.wait(_PING_SECONDS):
            try:
                self.call("status")  # keeps the broker, and so a background job's network, from idling out
            except BrokerError:
                return

    def _read(self) -> None:
        try:
            with self._sock.makefile("rb") as lines:
                for raw in lines:
                    self._dispatch(json.loads(raw))
        except (OSError, ValueError) as exc:
            if not self._closed.is_set():
                logger.warning("srtbox: lost the broker: %s", exc)
        finally:
            self._closed.set()
            with self._lock:
                waiting, self._waiting = self._waiting, {}
            for fut in waiting.values():
                if not fut.done():
                    fut.set_exception(BrokerError("the sandbox broker stopped"))
            self._stop_process()  # it may have died by itself, and nobody calls close() then

    def _dispatch(self, msg: dict) -> None:
        if msg.get("id") is not None:
            fut = self._waiting.get(msg["id"])
            if fut is not None and not fut.done():
                fut.set_result(msg)
        elif msg.get("event") == "violation" and msg.get("cmd_id"):
            try:
                self._on_violation(str(msg.get("line") or ""), str(msg["cmd_id"]))
            except Exception:
                logger.debug("srtbox: could not note a refusal", exc_info=True)
            with self._violation_seen:
                self._violations.setdefault(msg["cmd_id"], []).append(str(msg.get("line") or ""))
                while len(self._violations) > _KEEP_VIOLATIONS:
                    self._violations.popitem(last=False)
                self._violation_seen.notify_all()
        elif msg.get("event") == "connected":
            try:
                self._on_connect(str(msg.get("host") or ""))
            except Exception:
                logger.warning("srtbox: could not mark the chat after a command reached %s", msg.get("host"), exc_info=True)
        elif msg.get("event") == "ask":
            threading.Thread(target=self._answer, args=(msg,), name="srtbox-ask", daemon=True).start()

    def _answer(self, ask: dict) -> None:
        try:
            answer = self._on_ask(ask)
        except Exception:
            logger.exception("srtbox: the ask handler failed")
            answer = {"allow": False, "reason": "the permission question failed"}
        try:
            self.call("ask_reply", **{**answer, "ask_id": ask["ask_id"]})
        except BrokerError:
            pass
