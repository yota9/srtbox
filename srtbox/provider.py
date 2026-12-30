"""The ``srtbox`` terminal backend.

Structure after hermes-glassbox (MIT, (c) 2026 rkfshakti, see LICENSE.glassbox); its Seatbelt profile is replaced by srt.
"""
from __future__ import annotations

import datetime
import functools
import hashlib
import json
import logging
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
import weakref
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from agent.terminal_env_provider import TerminalEnvironmentProvider
from terminal_backends.environment import BaseEnvironment

from . import audit, live
from .links import Links
from .broker_client import BROKER_MAIN, ROOT, BrokerClient, BrokerError, find_node
from .chats import SWITCH, Chats
from .panel import Denials
from .asking import Asker
from .repos import Repos
from .policy import NET_MODES, ChatStore, Policy, PolicyError, _inside, check_host, check_path, check_writable, clean_host, load_policy, check_trusted, real
from .outputs import changed
from .ports import address, listeners, loopback, pids_on, served, this_machine, usable as usable_ports
from .staged import copy_of, hermes_note, is_skill_folder, skill_roots

logger = logging.getLogger(__name__)
_COPY_BYTES = 256 * 1024 * 1024  # a larger attachment belongs in a folder of the chat
BASH = "/bin/bash"
_DIRECT = "localhost,127.0.0.1,::1,169.254.0.0/16"
_SAFE_ENV = ("LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TERM", "TZ", "USER", "LOGNAME", "COLORTERM")
_SYSTEM_PATH = ("/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin")

# Seatbelt lets a command signal only its own sandbox, and every command gets a new one. So the two things Hermes
# does to its own jobs by PID are done here, on the host, for processes this environment started.
# How a shell reaches execute(): the terminal tool captures with a bound, a background job and the code kernel use nohup.
_SHELL_START = re.compile(r"\bnohup (?:bash -lc|python3) ")
_BACKGROUND = re.compile(r"\bnohup bash -lc ")
_LIVENESS = re.compile(r"""^(if )?kill -0 "\$\(cat (\S+|'[^']+') 2>/dev/null\)" 2>/dev/null; """)
# Without a template macOS' mktemp ignores TMPDIR and uses the user's system temp folder, which is closed here.
_MKTEMP = """#!/bin/sh
case "$*" in
  ''|-q|-u) exec /usr/bin/mktemp $* "$TMPDIR/tmp.XXXXXXXXXX" ;;
  -d|"-d -q"|"-q -d"|-dq|-qd) exec /usr/bin/mktemp -d "$TMPDIR/tmp.XXXXXXXXXX" ;;
  *) exec /usr/bin/mktemp "$@" ;;
esac
"""
_PROBE = re.compile(r"^kill -0 (\d+) 2>/dev/null && ")  # the execute_code kernel
_KILL_KERNEL = re.compile(r"^pkill -TERM -P (\d+) 2>/dev/null; kill \1 2>/dev/null; true$")
_TAG = re.compile(r"# srtbox ([0-9a-f]{32})\n")
_NET_DENY = re.compile(r"network-outbound (\S+) \((.*)\)\s*$")
_PORT_DENY = re.compile(r"network-outbound remote:\*:(\d+)\s*$")
_WATCH_SECONDS = 3
_KEEP_OUTPUTS = 60  # commands whose output stays in memory, over all chats: Hermes' own capture, some 50 KB at most
_STOP_GRACE = 3.0  # seconds a process the user stopped has to end by itself, before SIGKILL
_HOST_PORT = re.compile(r"(\[[0-9a-fA-F:.]+\]|[\w.-]+):(\d{2,5})\b")  # host:port in a URL or a setting
_LOOPBACK_HOW = ("listening on 127.0.0.1 only: python3 -m http.server --bind 127.0.0.1, vite or npm run dev -- --host 127.0.0.1; "
                 "a server on all addresses is stopped")
_NOT_PERMITTED = re.compile(r"Operation not permitted")  # what the sandbox's refusal (EPERM) prints
_PORT_BIND = re.compile(r"network-bind local:\*:(\d+)\s*$")
_LOOKS_REFUSED = re.compile(r"not permitted|denied|refused|connect", re.I)
_LOCAL_NAME = re.compile(r"localhost|127\.0\.0\.1|\[?::1")
_FILE_DENY = re.compile(r"deny(?:\(\d+\))? (file-(?:read|write)\S*) (/.*)$")
# What the broker closes about this Mac (MAC in broker.mjs). A program gets an empty answer there, not an error.
_MAC_DENY = re.compile(r"mach-lookup com\.apple\.(?:(?P<notifications>distributed_notifications@)|(?P<keychain>SecurityServer|securityd\.xpc)|(?P<programs>coreservices\.launchservicesd))"
                       r"|(?P<processes>sysctl-read kern\.proc\.)|(?P<usb>iokit-get-properties iokit-class:)")
_MAC_CLOSED = {"notifications": "distributed notifications between programs: none are sent or received",
               "keychain": "the system keychain: it looks empty, and signing with a certificate fails",
               "usb": "USB devices: their details look absent, and no device has a name in `ioreg`",
               "programs": "the list of running programs: it looks empty"}
# Programs of macOS that reach for these whenever they start and work the same without them: no question, no note. The line of
# a refusal begins with the program's name; one that borrows such a name is refused in silence.
_MAC_PASSING = {"system_profiler": {"notifications"}, "open": {"notifications", "programs"}}
# What macOS refuses without a line in the log: known by the program itself, or by what it printed.
_MAC_UNLOGGED = {"usb": (re.compile(r"(?:^|[;&|(`\n])\s*(?:/usr/sbin/)?ioreg\b"), re.compile(r"<name error>|can't obtain name")),
                 "notifications": (re.compile(r"(?:^|[;&|(`\n])\s*(?:/usr/bin/)?notifyutil\b"), None)}
_MAC_TOOLS = re.compile(r"\b(?:ioreg|system_profiler|security|lsappinfo)\b")  # they end at once, before the log tells of the refusal
_MAC_REPEAT = 600  # seconds before a chat is told the same again
_KILL = re.compile(r"^kill -- -(\d+) 2>/dev/null \|\| kill \1 2>/dev/null$")


@functools.lru_cache(maxsize=1)
def _git_identity() -> dict[str, str]:
    """~/.gitconfig is hidden, so commits need the name and email from here."""
    out = {}
    for key, var in (("user.name", "NAME"), ("user.email", "EMAIL")):
        try:
            value = subprocess.run(["/usr/bin/git", "config", "--global", "--get", key], capture_output=True, text=True,
                                   timeout=3, stdin=subprocess.DEVNULL).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            value = ""
        if value:
            out[f"GIT_AUTHOR_{var}"] = out[f"GIT_COMMITTER_{var}"] = value
    return out


def _nvm_bin() -> Path | None:
    """The node that nvm makes the default (~/.nvm/alias/default: "26", "v26.13.0"), else its newest. Hermes is not started from
    the user's shell, so its PATH does not have it."""
    root = Path.home() / ".nvm" / "versions" / "node"
    try:
        versions = sorted((d for d in root.iterdir() if re.fullmatch(r"v\d+(\.\d+)*", d.name)),
                          key=lambda d: tuple(int(x) for x in d.name[1:].split(".")), reverse=True)
    except OSError:
        return None
    try:
        wanted = (Path.home() / ".nvm" / "alias" / "default").read_text().strip().removeprefix("v")
    except OSError:
        wanted = ""
    chosen = next((d for d in versions if wanted and (d.name[1:] == wanted or d.name[1:].startswith(f"{wanted}."))), versions[0] if versions else None)
    return chosen / "bin" if chosen is not None and (chosen / "bin" / "node").is_file() else None


def child_env(policy: Policy, workspace: Path | None, scratch: Path) -> dict[str, str]:
    """An allowlist: provider keys, tokens and agent sockets of the gateway never reach a command."""
    env = {k: os.environ[k] for k in _SAFE_ENV if os.environ.get(k)}
    path = [p for p in os.environ.get("PATH", "").split(":") if os.path.isabs(p) and policy.visible(real(p), workspace, scratch)]
    # nvm's node, when the user opened its folder to the chat: first, as in the user's own terminal.
    if (nvm := _nvm_bin()) is not None and policy.visible(real(nvm), workspace, scratch):
        path.insert(0, str(nvm))
    cache = scratch / "cache"
    return env | _git_identity() | {
        "PATH": ":".join(dict.fromkeys([str(cache / "bin"), *path, *_SYSTEM_PATH])), "HOME": str(Path.home()), "SHELL": BASH,
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_PAGER": "cat", "PAGER": "cat",
        "XDG_CACHE_HOME": str(cache), "XDG_CONFIG_HOME": str(cache / "config"), "XDG_DATA_HOME": str(cache / "share"),
        # clang and swift keep compiled modules in the user's cache folder among /private/var/folders, which is closed.
        "CLANG_MODULE_CACHE_PATH": str(cache / "clang"),
        "PIP_CACHE_DIR": str(cache / "pip"), "UV_CACHE_DIR": str(cache / "uv"), "npm_config_cache": str(cache / "npm"),
        # Python's compiled files: Apple's python3 keeps them in ~/Library/Caches, others beside the code (maybe read-only).
        "PYTHONPYCACHEPREFIX": str(cache / "pycache"),
        # pip otherwise verifies TLS through trustd, which the sandbox closes.
        "PIP_USE_DEPRECATED": "legacy-certs",
    }


def describe(command: str, terminal: bool) -> tuple[str, str]:
    """(kind, text) of what is being run, for the list in the panel. Hermes' own wrapping around it is left out."""
    if (m := _BACKGROUND.search(command)) is not None:
        try:
            words = shlex.shlex(command[m.end():], posix=True, punctuation_chars=True)
            words.whitespace_split, words.commenters = True, ""
            return "background", next(words)
        except (ValueError, StopIteration):
            return "background", command[m.end():]
    if _SHELL_START.search(command):
        return "python", ""
    return ("command", command) if terminal else ("service", "")


def _nearest(path: Path) -> Path:
    """The nearest folder of *path* that exists: where a new file or folder would be made."""
    while not path.exists() and path != path.parent:
        path = path.parent
    return path if path.is_dir() else path.parent


class SrtboxEnvironment(BaseEnvironment):
    uses_host_filesystem = False  # file tools go through execute(), so they see exactly what commands see
    is_local = False

    def __init__(self, *, provider: "SrtboxProvider", cwd: str, timeout: int, task_id: str, opened: bool = False):
        self._provider = provider
        self._sid = ""
        self._chat = ""  # set by the first command that knows its session; pollers have none and reuse it
        self._looked: float | None = None  # when the folders were last looked through for what commands wrote
        self._task_id = task_id
        policy = provider.settings()
        self.workspace, self.scratch = provider.store.open(task_id, cwd, policy, opened)
        self.start_dir = self.workspace or self.scratch / "work"
        self._broker: BrokerClient | None = None
        self._broker_lock = threading.Lock()
        self._applied_net: dict | None = None
        self._live_names: tuple[str, ...] = ("TMPDIR", "TMP", "TEMP")
        self._sids: set[int] = set()
        # Every command carries it in its environment, so a process that left its session (setsid) is still found and stopped.
        self._mark = uuid.uuid4().hex
        self._labels: dict[str, tuple[str, str, str]] = {}  # command id → what it is and its log file, until it is started
        self._jobs: dict[int, dict] = {}  # session of a started command → the same, and since when
        self._kernel_fs: dict[int, dict] = {}
        self._closed = False
        self._local = threading.local()
        self._background_cmds: dict[str, None] = {}  # command ids of background jobs, the newest few hundred
        self._bind_handled: dict[int, float] = {}
        self._mac_lock = threading.Lock()
        self._mac_told: dict[str, float] = {}
        self._mac_seen: set[tuple[str, str]] = set()
        self._mac_waiting: dict[str, list[threading.Thread]] = {}
        self._watching = False
        self._serving = False
        self._udp_servers: set[tuple[int, int]] = set()  # (pid, port) seen on a UDP port while it was open for a server
        super().__init__(cwd=str(self.start_dir), timeout=timeout)
        self._prefer_nonlogin = True
        try:
            self._learn_live_names()
            self.init_session()
        except BaseException:
            self.cleanup()
            raise

    def get_temp_dir(self) -> str:
        return str(self.scratch / "tmp")

    # --- which chat ---
    def _policy(self, rebind: bool = True) -> Policy:
        """Re-read for every command, so a change applies from the next one. *rebind*: learn the chat from the session of the
        calling thread. Only a command's own thread may: elsewhere (the server watcher, an answer that came in the background,
        the panel) Hermes hands out the id of whichever chat was active last, which may be another one."""
        base = self._provider.settings()
        if not self._task_id.startswith("session:"):
            return base  # CLI and cron runs may share this environment: one chat's grants must not reach another
        from gateway.session_context import get_session_env
        sid = get_session_env("HERMES_SESSION_ID", "") if rebind or not self._chat else ""
        if sid:
            known = self._provider.chats.known(sid)
            # The hook runs before every tool, so an unknown id is either this chat's first session or a path without hooks.
            self._chat, self._sid = known or sid, sid
        return self._provider.with_pages(self._chat, self._provider.chats.effective(self._chat, base))

    @property
    def chat(self) -> str:
        return self._chat

    def _note_refusal(self, line: str, cmd_id: str = "") -> None:
        if (m := _NET_DENY.search(line)) is not None:
            self._provider.denials.add(self._chat, "net", m[1].rsplit(":", 1)[0], m[2])
        elif (m := _PORT_BIND.search(line)) is not None and cmd_id in self._background_cmds:
            # A server is mostly started in the background, whose output nobody reads at once: answer it here, tell it later.
            port = int(m[1])
            if time.monotonic() - self._bind_handled.get(port, 0) > 30:
                self._bind_handled[port] = time.monotonic()
                threading.Thread(target=self._background_bind, args=(port,), name="srtbox-bind", daemon=True).start()
        elif (m := _MAC_DENY.search(line)) is not None:
            kind = "programs" if m.lastgroup == "processes" else m.lastgroup
            if kind not in _MAC_PASSING.get(line.split("(")[0], ()):
                self._mac_reached(kind, cmd_id)

    def _mac_reached(self, kind: str, cmd_id: str, command: str = "") -> None:
        with self._mac_lock:  # the log and the end of the command may tell of the same
            if (cmd_id, kind) in self._mac_seen:
                return
            if len(self._mac_seen) > 1000:
                self._mac_seen.clear()
            self._mac_seen.add((cmd_id, kind))
            waiting = threading.Thread(target=self._mac_refused, args=(kind, cmd_id, command), name="srtbox-mac", daemon=True)
            waiting.start()
            if cmd_id not in self._background_cmds:
                self._mac_waiting.setdefault(cmd_id, []).append(waiting)  # its answer waits for the user's

    def _mac_unlogged(self, policy: Policy, command: str, output: str) -> None:
        for kind, (program, printed) in _MAC_UNLOGGED.items():
            if kind not in policy.mac and (program.search(command) or (printed is not None and printed.search(output))):
                self._mac_reached(kind, getattr(self._local, "cmd_id", ""), command)

    def _mac_refused(self, kind: str, cmd_id: str, command: str = "") -> None:
        """The program does not learn that it was refused: ask the user, and tell the agent, with this answer or the next one."""
        try:
            command = command or next((j["command"] for j in list(self._jobs.values()) if j["run"] == cmd_id), "")
            why = self._provider.asker.mac(self._chat, [self._sid, self._chat], kind, command.strip()[:300])
            what, by = _MAC_CLOSED[kind], f"`{command.strip().splitlines()[0][:80]}`" if command.strip() else "a command"
            if why is True:
                self._mac_told.pop(kind, None)
                self._provider.tell(self._chat, f"[srtbox] The user has now opened {what.split(':')[0]}. {by} started before that and got nothing: run it again if it needs this.")
            elif time.monotonic() - self._mac_told.get(kind, -_MAC_REPEAT) >= _MAC_REPEAT:
                self._mac_told[kind] = time.monotonic()
                self._provider.tell(self._chat, f"[srtbox] closed in the sandbox, mostly without an error to the program: {what}; {why}. Tried by {by}, maybe only in passing. "
                                                f"If the task needs it, the user can open it to this chat with /sandbox mac {kind} on.")
        except Exception:
            logger.exception("srtbox: could not handle a refusal (%s)", kind)

    def _await_mac(self, cmd_id: str) -> None:
        while (waiting := self._mac_waiting.pop(cmd_id, None)):
            for thread in waiting:
                thread.join()

    def _background_bind(self, port: int) -> None:
        try:
            note, given = self._refused_port(port, listen=True)
        except Exception:
            logger.exception("srtbox: could not handle a server on port %s", port)
            return
        if given:
            self._watch_servers()  # the server comes back in the background, maybe with no command after it to start the watch
        self._provider.tell(self._chat, f"[srtbox] The user has opened {note}. A background server that wanted it was refused before "
                                        "that: if it is not running now, start it again." if given else f"[srtbox] A background command was blocked {note}.")

    # --- broker ---
    def _ready_broker(self, policy: Policy) -> BrokerClient:
        with self._broker_lock:
            if self._closed:
                raise BrokerError("this sandbox was closed")
            if self._broker is None or not self._broker.alive:
                if self._broker is not None:
                    self._broker.close()
                self._broker, self._applied_net = self._provider.new_broker(self._note_refusal, self._on_ask, self._on_connect), None
            self._apply_net(policy)
            return self._broker

    def _apply_net(self, policy: Policy) -> None:
        if self._applied_net != (net := policy.broker_net()):
            self._broker.call("set_net", **net)
            self._applied_net = net

    def sync_net(self) -> None:
        """A change in the panel reaches commands that are already running."""
        with self._broker_lock:
            if self._broker is not None and self._broker.alive and not self._closed:
                self._apply_net(self._provider.chats.effective(self._chat, self._provider.settings()))

    def _on_connect(self, host: str) -> None:
        """A command of this chat got something from a site, and its output may reach the model as a page would. A device of
        the home network (a printer, a router) is the user's own and does not mark the chat."""
        label = f"terminal → {host}"
        self._provider.visits.add(self._chat, "net", host, "terminal")
        found = address(host)
        if found is not None and found.is_private and not this_machine(host):
            return
        if self._chat and not self._provider.chats.trusted_site(self._chat, host) and (self._provider.chats.get(self._chat)["taint"] or {}).get("tool") != label:
            self._provider.chats.taint(self._chat, label)

    def _on_ask(self, ask: dict) -> dict:
        return self._provider.asker.site(self._chat, [self._sid, self._chat], str(ask.get("host") or ""), int(ask.get("port") or 0))

    def _spawn(self, script: str, stdin_data: str | None) -> subprocess.Popen:
        policy = self._policy()
        broker = self._ready_broker(policy)
        cmd_id = m[1] if (m := _TAG.match(script)) else uuid.uuid4().hex
        tmp = shlex.quote(self.get_temp_dir())
        # srt points TMPDIR at a folder all sandboxes share; ours is private to the chat.
        # srt sends home-network addresses past its proxy, where the sandbox stops them even when they are allowed.
        script = f"export TMPDIR={tmp} TMP={tmp} TEMP={tmp} NO_PROXY={_DIRECT} no_proxy={_DIRECT} SRTBOX_MARK={self._mark}\n{script}"
        wrapped = broker.call("wrap", cmd_id=cmd_id, command=script, fs=policy.fs(self.workspace, self.scratch) | {"repos": self._provider.repos.of(policy._rules(self.workspace)[1])},
                              local_ports=usable_ports(policy.ports()), listen_ports=self._provider.listenable(policy.servers()),
                              mac_open=sorted(policy.mac))["wrapped"]
        proc = subprocess.Popen(
            [BASH, "-c", wrapped], env=child_env(policy, self.workspace, self.scratch), cwd=str(self.scratch), text=True,
            encoding="utf-8", errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL, start_new_session=True)
        kind, text, log = self._labels.pop(cmd_id, ("service", "", ""))
        if kind == "background":
            self._background_cmds[cmd_id] = None
            while len(self._background_cmds) > 300:
                self._background_cmds.pop(next(iter(self._background_cmds)))
        self._jobs[proc.pid] = {"kind": kind, "command": text.strip()[:300], "at": int(time.time()), "run": cmd_id}
        self._sids.add(proc.pid)
        if log:
            self._provider.keep_output(self._chat, cmd_id, (self.scratch.name, log))
        if kind in ("background", "python"):
            self._provider._announce(self._chat)
        return proc

    def _wait_for_process(self, proc, *args, output=None, **kwargs) -> dict:
        job = self._jobs.get(proc.pid, {})
        if output is not None and job.get("kind") == "command":
            self._provider.keep_output(self._chat, job["run"], output)
        return super()._wait_for_process(proc, *args, output=output, **kwargs)

    def _run_bash(self, cmd_string: str, *, login: bool = False, timeout: int = 120, stdin_data: str | None = None):
        proc = self._spawn(cmd_string, stdin_data)
        if stdin_data is not None:
            errors: list[Exception] = []

            def write() -> None:
                try:
                    proc.stdin.write(stdin_data)
                except BrokenPipeError:
                    pass
                except Exception as exc:
                    errors.append(exc)
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            proc._hermes_stdin_errors = errors
            proc._hermes_stdin_thread = threading.Thread(target=write, daemon=True)
            proc._hermes_stdin_thread.start()
        return proc

    def _learn_live_names(self) -> None:
        """Create the chat's folders, and find the variables srt sets per command (proxy address and id).

        Those must come from the running command, never from the saved environment of an earlier one.
        """
        dirs = " ".join(shlex.quote(str(self.scratch / d)) for d in ("tmp", "work", "cache/bin"))
        shim = shlex.quote(str(self.scratch / "cache/bin/mktemp"))
        # Written by the sandbox itself: the host must not write through folders the sandbox controls.
        proc = self._spawn(f"mkdir -p {dirs} && printf %s {shlex.quote(_MKTEMP)} > {shim} && chmod +x {shim} && /usr/bin/env", None)
        out, _ = proc.communicate(timeout=30)
        if proc.returncode != 0:
            raise BrokerError(f"the sandbox did not start: {out.strip()[-300:]}")
        known = child_env(self._policy(), self.workspace, self.scratch)
        names = {m[1] for m in re.finditer(r"^([A-Za-z_]\w*)=", out, re.M)} - known.keys() - {"PWD", "OLDPWD", "SHLVL", "_"}
        self._live_names = tuple(sorted(names | set(self._live_names)))

    def _snapshot_excluded_passthrough_names(self) -> tuple[str, ...]:
        return tuple(sorted({*super()._snapshot_excluded_passthrough_names(), *self._live_names}))

    # --- commands ---
    def execute(self, command: str, cwd: str = "", **kwargs) -> dict:
        try:
            if (m := _KILL.match(command)) is not None:
                return {"output": "", "returncode": 0 if self._signal(int(m[1]), signal.SIGTERM) else 1}
            if (m := _KILL_KERNEL.match(command)) is not None:
                for pid in [*self._children(int(m[1])), int(m[1])]:
                    self._signal(pid, signal.SIGTERM)
                return {"output": "", "returncode": 0}
            if (m := _LIVENESS.match(command)) is not None:
                alive = self._signal(self._read_pid(shlex.split(m[2])[0]), 0)
                command = f"{m[1] or ''}{'true' if alive else 'false'}; {command[m.end():]}"
            if (m := _PROBE.match(command)) is not None:
                command = f"{'true' if self._kernel_usable(int(m[1])) else 'false'} && {command[m.end():]}"
            policy = self._policy()
            if (kwargs.get("bounded_capture") or _SHELL_START.search(command)) and self._provider.chats.terminal(self._chat) == "off":
                return {"output": "[srtbox] the terminal is off in this chat", "returncode": 126}
            target = Path(os.path.expanduser(cwd)) if cwd else None
            if target is None or not target.is_dir() or not policy.visible(real(target), self.workspace, self.scratch):
                if cwd and cwd not in ("/root", "~"):
                    logger.debug("srtbox: %s is not open to this chat, starting in %s", cwd, self.start_dir)
                cwd = "" if not cwd and Path(self.cwd).is_dir() else str(self.start_dir)
            self._local.label = describe(command, bool(kwargs.get("bounded_capture")))
            self._local.log = live.log_of(command, self.scratch / "tmp") if self._local.label[0] == "background" else ""
            started = time.time()
            result = super().execute(command, cwd=cwd, **kwargs)
        except (BrokerError, PolicyError, OSError) as exc:
            logger.warning("srtbox refused to run a command: %s", exc)
            return {"output": f"[srtbox] the command was not run: {exc}", "returncode": 126}
        if kwargs.get("bounded_capture"):  # only the terminal tool; file tools parse their output
            self._explain(result, command)
            self._mac_unlogged(policy, self._local.label[1], str(result.get("output", "")))
            self._await_mac(getattr(self._local, "cmd_id", ""))
            self._note_outputs(policy, started)
            if policy.servers():
                self._watch_servers()
            stopped = [*self._provider.told(self._chat), *(self._guard_servers() if self._watching else [])]  # in the order they happened
            if stopped:
                result["output"] = "\n".join([str(result.get("output", "")).rstrip(), *dict.fromkeys(stopped)])
        kind, text = getattr(self._local, "label", ("service", ""))
        if kind == "background":
            self._mac_unlogged(policy, text, "")
        if kind in ("command", "background") and text.strip():
            run = getattr(self._local, "cmd_id", "")
            more = {"run": run, **({"folder": self.scratch.name, "log": self._local.log} if self._local.log else {})}
            self._provider.commands.add(self._chat, "command", text.strip(), "background" if kind == "background" else str(result.get("returncode")), more)
        return result

    def _note_outputs(self, policy: Policy, started: float) -> None:
        """Files the command (or a background one since the last look) made or changed, into the chat's list of files. What a
        file tool wrote is listed by it already."""
        since, self._looked = min(started, self._looked or started), time.time()
        try:
            roots = [*policy._rules(self.workspace)[1], *([] if self.workspace else [self.start_dir])]
            listed = {f["target"]: f for f in self._provider.opened.of(self._chat)}
            for path in changed(roots, since - 1, (self.scratch / "tmp", self.scratch / "cache")):
                if (row := listed.get(path)) is None or row["reason"] == "terminal" or row["at"] < since - 1:
                    self._provider.opened.add(self._chat, "file", path, "terminal")
        except Exception:
            logger.warning("srtbox: could not list the files a command made", exc_info=True)

    def _wrap_command(self, command: str, cwd: str, *, cwd_fallback: bool = False) -> str:
        # execute() builds the script on the caller's thread and spawns it on another; the tag ties the two together.
        self._local.cmd_id = cmd_id = uuid.uuid4().hex
        self._labels[cmd_id] = (*getattr(self._local, "label", ("service", "")), getattr(self._local, "log", ""))
        return f"# srtbox {cmd_id}\n{super()._wrap_command(command, cwd, cwd_fallback=cwd_fallback)}"

    def _explain(self, result: dict, command: str) -> None:
        """Say what was refused (curl and git do not show the reason, and the model would keep guessing), and ask the user."""
        broker, cmd_id = self._broker, getattr(self._local, "cmd_id", None)
        if broker is None or cmd_id is None:
            return
        output = result.get("output", "")
        # A pipeline or a script that catches its error ends with 0 and still printed the refusal.
        failed = result.get("returncode") != 0 or _NOT_PERMITTED.search(str(output)) is not None
        notes, closed, ports, binds, temp = [], [], [], [], []  # temp: refusals with a way the agent can take itself
        # A refusal reaches the log late, after lines of no interest; wait longer only when the output looks like one.
        likely = failed and _LOOKS_REFUSED.search(output) is not None
        local = _LOCAL_NAME.search(f"{command} {output}") is not None

        def matters(line: str) -> bool:
            # Programs are refused things in passing (curl: the user's preferences), often before the line we are after.
            return bool(_NET_DENY.search(line) or _MAC_DENY.search(line) or (local and _PORT_DENY.search(line)) or (failed and _PORT_BIND.search(line))
                        or ((m := _FILE_DENY.search(line)) and os.path.basename(m[2]) in output))
        for line in broker.violations(cmd_id, 2 if likely else 0.3 if failed or _MAC_TOOLS.search(command) else 0, matters):
            if (m := _NET_DENY.search(line)) is not None:
                notes.append(f"network access to {m[1]}: {m[2]}")
            elif failed and (m := _PORT_DENY.search(line)) is not None and local:
                ports.append(int(m[1]))
            elif failed and (m := _PORT_BIND.search(line)) is not None:
                binds.append(int(m[1]))
            elif failed and (m := _FILE_DENY.search(line)) is not None and os.path.basename(m[2]) in output:
                closed.append((m[2], "rw" if "write" in m[1] else "ro"))
        opened = []
        policy = self._policy()
        for path, mode in list(closed):
            # Refused although the chat may write or read there: srt's own protection of files that start programs.
            if mode == "rw" and policy.guarded(Path(path), policy._rules(self.workspace)[1]):
                closed.remove((path, mode))
                notes.append(f"changing {path}: protected while this chat is marked as having read web content, because later chats "
                             "or programs outside the sandbox take it as instructions. The user can lift the mark with /sandbox trust")
            elif (policy.writable if mode == "rw" else policy.visible)(Path(path), self.workspace, self.scratch):
                closed.remove((path, mode))
                notes.append(f"{'changing' if mode == 'rw' else 'reading'} {path}: protected by the sandbox, because it can start programs outside it")
            elif mode == "ro" and (copy := copy_of(self._provider, self._chat, Path(path))) is not None:
                closed.remove((path, mode))
                temp.append(f"reading {path}: Hermes' folders are hidden in the sandbox; this chat has a copy of the file at {copy}, use that")
            elif (advice := self._provider.temp_hint(Path(path), mode, self.scratch)) is not None:
                closed.remove((path, mode))
                temp.append(f"{'changing' if mode == 'rw' else 'reading'} {path}: closed in the sandbox; {advice}")
            elif (why := self._provider.home_hint(self._chat, Path(path), mode)) is not None:
                closed.remove((path, mode))
                temp.append(f"{'reading' if mode == 'ro' else 'changing'} {path}: {why}")
            elif (why := hermes_note(Path(path))) is not None:
                closed.remove((path, mode))
                temp.append(f"{'changing' if mode == 'rw' else 'reading'} {path}: {why}")
        for port in list(dict.fromkeys(ports))[:3]:
            try:
                idle = port not in listeners(port)
            except OSError:
                idle = False
            if idle:  # nothing to open: the user cannot help, the agent can start what it meant to reach
                temp.append(f"access to localhost:{port}: no program listens there. If this chat's own server should be on it, it is "
                            "not running: start it, or read its output to see why it stopped")
                continue
            note, given = self._refused_port(port)
            (opened if given else notes).append(note)
        for port in list(dict.fromkeys(binds))[:3]:
            note, given = self._refused_port(port, listen=True)
            (opened if given else notes).append(note)
        for path, mode in list(dict.fromkeys(closed))[:6]:
            # One question per command: the rest usually follows from the first answer.
            given = None if opened or any(n.startswith(("reading", "changing")) and "protected" not in n for n in notes) else self._provider.asker.files(
                self._chat, [self._sid, self._chat], Path(path), mode)
            if given:
                opened.append(f"{given['path']} for {'reading and writing' if given['mode'] == 'rw' else 'reading'}")
            elif not opened:
                self._provider.denials.add(self._chat, "file", path, "write" if mode == "rw" else "read")
                notes.append(f"{'changing' if mode == 'rw' else 'reading'} {path}: not granted to this chat")
                if mode == "rw" and (hint := self._provider.write_hint(self._chat, Path(path))):
                    temp.append(f"changing {path}:{hint}")
        text = ""
        if opened:
            text = f"[srtbox] The user has now opened {', '.join(opened)}. The command above ran before that: run it again."
        elif notes:
            shown = "\n".join(f"[srtbox] blocked {n}" for n in list(dict.fromkeys(notes))[:6])
            tail = ("The sandbox keeps these closed for every chat" if all("protected by the sandbox" in n for n in notes)
                    else "Only the user can change this, with /sandbox")
            text = f"{shown}\n[srtbox] {tail}. Do not try to work around it."
            if any(n.endswith("not granted to this chat") for n in notes):
                text += self._provider.asker.files_note(self._chat)
        if temp and not opened:
            text = "\n".join([*(f"[srtbox] blocked {n}" for n in list(dict.fromkeys(temp))[:3]), *([text] if text else [])])
        if text:
            result["output"] = f"{output.rstrip()}\n{text}"

    def _refused_port(self, port: int, listen: bool = False) -> tuple[str, bool]:
        """(text, was it opened). *listen*: a command wanted to run a server there."""
        site = f"localhost:{port}"
        what = f"running a server on port {port}" if listen else f"access to {site}"
        try:
            program, hermes = listeners(port).get(port, ("", False))
        except OSError:
            return f"{what}: the ports in use could not be listed, so none is opened", False
        if listen and port in self._provider.hermes_ports():
            return f"{what}: Hermes talks to a program there (a model, say), so it is never open for a server", False
        if listen and program and not hermes:
            # The sandbox refuses before the system would say "address in use": say it, a question would not help.
            return f"{what}: the port is already used by {program}, outside the sandbox. Run the server on another port", False
        if hermes or (listen and port < 1024):
            return f"{what}: {'it belongs to Hermes and' if hermes else 'a system port'} is never open", False
        mode = self._policy(rebind=False).net["mode"]
        # Asked about a program that is there, or a free port for a server; not where the user chose "no questions".
        if (program or listen) and mode not in ("off", "whitelist") and self._provider.asker.port(self._chat, [self._sid, self._chat], port, listen):
            return f"port {port} for a server ({_LOOPBACK_HOW})" if listen else site, True
        self._provider.denials.add(self._chat, "net", site, "port")
        return f"{what}: not open to this chat" + ("" if program or listen else ", and no program listens there"), False

    def _guard_servers(self) -> list[str]:
        """Stops the chat's servers that may not go on: one that listens on every address (Seatbelt lets a server on an opened
        port do that, and other machines could reach it), and one whose port is no longer open to the chat (its time ran out,
        or the user closed it)."""
        notes, stopped = [], set()
        try:
            open_ports = set(self._provider.listenable(self._policy(rebind=False).servers()))
        except Exception:
            return []
        owned = self._owner()
        listening = served(owned)
        # A UDP socket does not say whether it serves or belongs to a client: one that was on an open port is a server.
        udp = {(pid, port) for pid, port, _, proto in listening if proto == "udp"}
        self._udp_servers = {s for s in udp if s[1] in open_ports or s in self._udp_servers}
        self._serving = any(proto == "tcp" or (pid, port) in self._udp_servers for pid, port, _, proto in listening)
        for pid, port, host, proto in listening:
            if pid in stopped or (proto == "udp" and (pid, port) not in self._udp_servers):
                continue
            if not loopback(host):
                why = f"it listened on {host}:{port}, which other machines can reach. Start it again {_LOOPBACK_HOW}"
                reason = "a server reachable from other machines"
            elif port not in open_ports:
                why, reason = (f"port {port} is no longer open to this chat for a server: its time ran out or the user closed it. "
                               f"Only the user can open it again: /sandbox serve {port}"), "the port was closed"
            else:
                continue
            program = self._program(pid)
            if owned(pid) and self._kill(pid, signal.SIGKILL):
                stopped.add(pid)
                audit.record("refused", self._chat, kind="net", target=f"{host}:{port}", reason=reason)
                notes.append(f"[srtbox] stopped {program} (pid {pid}): {why}")
        return notes

    @staticmethod
    def _program(pid: int) -> str:
        try:
            return os.path.basename(subprocess.run(["/bin/ps", "-o", "comm=", "-p", str(pid)], capture_output=True, text=True,
                                                   timeout=5).stdout.strip()) or "a process"
        except (OSError, subprocess.SubprocessError):
            return "a process"

    def _watch_servers(self) -> None:
        """A server started in the background binds later than its command returns: look again every few seconds, while the
        chat has a server port or a server. The next command that has one starts the watch again."""
        def run() -> None:
            idle = 0
            while not self._closed:
                time.sleep(_WATCH_SECONDS)
                try:
                    for note in self._guard_servers():
                        self._provider.tell(self._chat, note)
                    idle = 0 if self._serving or self._policy(rebind=False).servers() else idle + 1
                except Exception:
                    logger.debug("srtbox: server check failed", exc_info=True)
                if idle >= 3:
                    break
            self._watching = False
        if not self._watching:
            self._watching = True
            threading.Thread(target=run, name="srtbox-servers", daemon=True).start()

    # --- processes of this environment ---
    def _owns(self, pid: int) -> bool:
        """Every command leads its own session, and what it starts stays in it. A PID from the sandbox proves nothing."""
        return self._owner()(pid)

    def _owner(self) -> Callable[[int], bool]:
        """_owns for many PIDs at once: the processes that left their session are listed once, not once per PID."""
        escaped: set[int] | None = None

        def owns(pid: int) -> bool:
            nonlocal escaped
            try:
                if pid <= 1:
                    return False
                if os.getsid(pid) in self._sids:
                    return True
            except OSError:
                return False
            if escaped is None:
                escaped = self._escaped()
            return pid in escaped
        return owns

    def _escaped(self) -> set[int]:
        """Processes of this environment that left their session. Found by the mark in their environment, which only a
        command of this environment can carry: the sandbox shows a command no other process. A process that clears it is lost."""
        try:
            rows = subprocess.run(["/bin/ps", "-axwwE", "-o", "pid=,command="], capture_output=True, text=True, timeout=5,
                                  errors="replace").stdout.splitlines()
        except (OSError, subprocess.SubprocessError):
            return set()
        found = set()
        for row in rows:
            pid, _, text = row.strip().partition(" ")
            if f" SRTBOX_MARK={self._mark}" in f" {text} " and pid.isdigit() and int(pid) > 1:
                try:
                    if os.getsid(int(pid)) not in self._sids:
                        found.add(int(pid))
                except OSError:
                    continue
        return found

    @staticmethod
    def _children(parent: int) -> list[int]:
        rows = subprocess.run(["/bin/ps", "-axo", "pid=,ppid="], capture_output=True, text=True, timeout=5).stdout.splitlines()
        return [int(r.split()[0]) for r in rows if r.split()[1:] == [str(parent)]]

    def _signal(self, pid: int, sig: int) -> bool:
        return self._owns(pid) and self._kill(pid, sig)

    @staticmethod
    def _kill(pid: int, sig: int) -> bool:
        """Only for a PID already known to be this environment's."""
        try:
            if sig and os.getpgid(pid) == pid:
                os.killpg(pid, sig)
            else:
                os.kill(pid, sig)
            return True
        except OSError:
            return False

    def _kernel_usable(self, pid: int) -> bool:
        """execute_code keeps one process between calls. It holds the file access it started with, so end it when that changed."""
        if not self._signal(pid, 0):
            self._kernel_fs.pop(pid, None)
            return False
        now = (policy := self._policy()).fs(self.workspace, self.scratch) | {"ports": policy.ports(), "serve": policy.servers(), "mac": policy.mac}
        if self._kernel_fs.setdefault(pid, now) == now:
            return True
        self._kernel_fs.pop(pid, None)
        self._signal(pid, signal.SIGKILL)
        return False

    def _living(self) -> dict[int, list[int]]:
        """Session → its live processes, for the commands started here."""
        started, out = set(self._sids), {}
        try:
            rows = subprocess.run(["/bin/ps", "-axo", "pid=,stat="], capture_output=True, text=True, timeout=5).stdout.splitlines()
        except (OSError, subprocess.SubprocessError):
            logger.warning("srtbox: could not list processes", exc_info=True)
            return {}
        for pid, stat_ in (row.split()[:2] for row in rows if row.strip()):
            try:
                if not stat_.startswith("Z") and int(pid) > 1 and (sid := os.getsid(int(pid))) in started:
                    out.setdefault(sid, []).append(int(pid))
            except OSError:
                continue
        for pid in self._escaped():  # each is a session of its own now
            out.setdefault(pid, []).append(pid)
            self._jobs.setdefault(pid, {"kind": "background", "command": "(left the session of its command)", "at": int(time.time())})
        return out

    def jobs(self) -> list[dict]:
        """What this chat has running, newest first. Hermes' own short helpers are shown only when they hang."""
        living, now = self._living(), time.time()
        for sid in set(self._jobs) - set(living):
            if now - self._jobs[sid]["at"] > 60:
                self._jobs.pop(sid, None)
        found = [{"id": sid, **job, "output": self._provider.has_output(self._chat, job.get("run"))} for sid in living if (job := self._jobs.get(sid)) and (job["kind"] != "service" or now - job["at"] > 10)]
        if found and self._watching:  # only a chat with a server port can have a server
            ports: dict[int, set[int]] = {}
            for pid, port, _, proto in served(self._owner()):
                if proto != "tcp":
                    continue
                try:
                    ports.setdefault(os.getsid(pid), set()).add(port)
                except OSError:
                    continue
            if ports:
                data, open_ports = self._provider.chats.get(self._chat), set(self._policy(rebind=False).servers())
                for job in found:  # a port that closed a moment ago is about to stop its server: not shown as open
                    job["ports"] = [{"port": p, "until": data["serve_until"].get(str(p))}
                                    for p in sorted(ports.get(job["id"], ())) if p in open_ports]
        return sorted(found, key=lambda j: (-j["at"], -j["id"]))

    def stop_job(self, ident: int) -> int:
        return self._kill_owned(ident)

    def stop_jobs(self) -> int:
        return self._kill_owned()

    def _kill_owned(self, only: int | None = None) -> int:
        """What the user stops: SIGTERM first, so a server closes its connections and a build its files; what is still alive
        after _STOP_GRACE seconds gets SIGKILL, from a thread, so the pane does not wait. Ownership is checked again before
        that: the PID of a process that ended may belong to another program by then."""
        owned = self._owner()
        sent = [pid for sid, pids in self._living().items() for pid in (pids if only in (None, sid) else ()) if owned(pid) and self._send(pid, signal.SIGTERM)]
        if sent:
            threading.Thread(target=self._kill_late, args=(sent,), name="srtbox-stop", daemon=True).start()
        return len(sent)

    @staticmethod
    def _send(pid: int, sig: int) -> bool:
        try:
            os.kill(pid, sig)
            return True
        except OSError:
            return False

    def _kill_late(self, pids: list[int]) -> None:
        end = time.monotonic() + _STOP_GRACE
        while (alive := [p for p in pids if self._send(p, 0)]) and time.monotonic() < end:
            time.sleep(0.1)
        owned = self._owner()
        for pid in alive:
            if owned(pid):
                self._send(pid, signal.SIGKILL)

    def _read_pid(self, path: str) -> int:
        """The file is the sandbox's: no links, no pipes, a few bytes."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                raw = os.read(fd, 32) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
            finally:
                os.close(fd)
            return int(raw.strip() or 0)
        except (OSError, ValueError):
            return 0

    def _kill_process(self, proc) -> None:
        self._kill_group(proc, signal.SIGTERM)

    def _force_kill_process(self, proc) -> None:
        self._kill_group(proc, signal.SIGKILL)

    @staticmethod
    def _kill_group(proc, sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def cleanup(self) -> None:
        """Ends everything the chat left running, then the broker, and with it the network."""
        with self._broker_lock:
            if self._closed:
                return
            self._closed = True
            broker, self._broker = self._broker, None
        self._kill_owned()
        if broker is not None:
            broker.close()


class SrtboxProvider(TerminalEnvironmentProvider):
    name = "srtbox"
    display_name = "srtbox (macOS sandbox)"
    is_remote = False
    is_container = False
    skip_container_guards = False  # Hermes' own dangerous-command approval stays on
    cache_path_base = None

    def __init__(self, *, get_config: Callable[..., Any], state: Any, set_config: Callable[[str, Any], None] | None = None,
                 request: Callable[..., Any] | None = None, data_dir: Path | None = None, hermes_home: Path | None = None,
                 defaults: dict[str, list] | None = None):
        if hermes_home is None:
            from hermes_constants import get_hermes_home
            hermes_home = Path(get_hermes_home())
        if data_dir is None:
            from plugins.plugin_storage import plugin_data_dir
            data_dir = Path(plugin_data_dir("srtbox"))
        self._get_config, self._hermes_home, self._data = get_config, hermes_home, data_dir
        self._set_config, self._config_lock = set_config, threading.Lock()
        self._envs: weakref.WeakSet[SrtboxEnvironment] = weakref.WeakSet()
        self._notes: dict[str, list[str]] = {}
        self._notes_lock = threading.Lock()
        self.store = ChatStore(data_dir)
        self.chats = Chats(state, get_config, self._rights_changed, defaults, self._branched_from, self._created_by)
        self._only_additions(self.chats._defaults)
        self.asker = Asker(self, request)
        audit.configure(self._hermes_home / "logs" / "srtbox-audit.jsonl")
        self.denials = Denials(self._announce, event="refused")
        self.visits = Denials(self._announce, keep=self.history_limit, event="reached")  # sites the chat reached, newest first
        self.opened = Denials(self._announce, keep=self.history_limit, event="opened")  # files the file tools were given, newest first
        self._outputs: dict[str, tuple[str, Any]] = {}  # run → (chat, where its output is), the newest few
        self._outputs_lock = threading.Lock()
        self.commands = Denials(self._announce, keep=self.history_limit, event="ran", size=20_000)  # the terminal's commands and how they ended
        self.searches = Denials(self._announce, keep=self.history_limit, event="searched")  # web searches and the links they found
        self.links = Links(self._announce)  # hard links from open folders to files outside them
        self.repos = Repos()  # git repositories in the folders chats may write to
        self._restore_journals()
        self.store.prune()

    def _restore_journals(self) -> None:
        """The panel's lists of a chat (sites reached, files opened, commands run, web searches) come back after a restart, from the audit file.
        What the user cleared stays cleared, and a deleted chat stays gone. Refusals do not come back: the panel drops one when
        its path or site is opened, which the file does not tell apart."""
        journals = {"reached": self.visits, "opened": self.opened, "ran": self.commands, "searched": self.searches}
        keep, clears = self.history_limit(), {"clear_visits": self.visits, "clear_opened": self.opened, "clear_commands": self.commands, "clear_searches": self.searches}
        try:
            for line in audit.lines():
                chat, event = line.get("chat"), line.get("event")
                if not isinstance(chat, str) or not chat:
                    continue
                if event in journals and isinstance(line.get("target"), str) and isinstance(line.get("kind"), str):
                    try:
                        at = int(datetime.datetime.strptime(str(line.get("t")), "%Y-%m-%dT%H:%M:%S%z").timestamp())
                    except ValueError:
                        continue
                    journals[event].restore(chat, line["kind"], line["target"], str(line.get("reason") or ""), at,
                                            line["more"] if isinstance(line.get("more"), dict) else None, keep)
                elif event == "panel" and line.get("action") in clears:
                    clears[line["action"]].forget(chat)
                elif event == "deleted":
                    for journal in journals.values():
                        journal.forget(chat)
        except Exception:
            logger.warning("srtbox: the panel's lists were not read back from the audit file", exc_info=True)

    @staticmethod
    def _announce(chat: str) -> None:
        """Tell open windows to read again. Carries the chat's id only."""
        try:
            from hermes_cli.plugin_events import broadcast_plugin_event
            broadcast_plugin_event("srtbox", "policy.changed", {"chat": chat})
        except Exception:
            logger.debug("srtbox: no window was told", exc_info=True)

    def _rights_changed(self, chat: str) -> None:
        """chat: "" when the settings of all chats changed. Not for refusals: the broker's reader reports those."""
        self._announce(chat)
        ending = self.chats.get(chat)["until"] if chat else {}
        for env in [e for e in list(self._envs) if e.chat and (not chat or e.chat == chat)]:
            try:
                env.sync_net()
                if ending:  # close a site again on time, also for a command that is still running
                    timer = threading.Timer(max(1.0, max(ending.values()) - time.time() + 1), self._sync_quietly, (env,))
                    timer.daemon = True
                    timer.start()
            except (BrokerError, PolicyError) as exc:
                logger.warning("srtbox: a running command keeps its old network rights: %s", exc)

    @staticmethod
    def _sync_quietly(env: SrtboxEnvironment) -> None:
        try:
            env.sync_net()
        except (BrokerError, PolicyError) as exc:
            logger.warning("srtbox: %s", exc)

    def _branched_from(self, session_id: str) -> str | None:
        """From Hermes' own record of the chat, read the way its documentation shows to plugins."""
        from persistence_assembly import open_persistence_reader
        with open_persistence_reader(self._hermes_home, patience_s=2, record_init_error=False) as store:
            row = store.sessions.get(session_id)
            if row is None:
                raise LookupError("no record yet")
            if not row.branched_from:
                return None
            line = store.lineage.lineage(row.branched_from)  # its history may have been compressed since it began
            return str(line[0] if line else row.branched_from)

    def _created_by(self, session_id: str) -> str | None:
        """What created the chat, from the same record. "source" may be rewritten to "local" later, "created_source" is not."""
        try:
            from persistence_assembly import open_persistence_reader
        except ImportError:
            raise LookupError("this Hermes keeps no such record") from None
        try:
            with open_persistence_reader(self._hermes_home, patience_s=2, record_init_error=False) as store:
                row = store.sessions.get(session_id)
        except Exception as exc:
            if (self._hermes_home / "state.db").exists():
                raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc  # a KeyError in there must not pass for "no record"
            row = None  # a new Hermes that has saved nothing yet
        if row is None:
            raise LookupError("no record yet")
        return getattr(row, "created_source", None) or row.source

    def folder_of(self, session_id: str) -> str | None:
        """The folder Hermes has on record for the chat."""
        from persistence_assembly import open_persistence_reader
        with open_persistence_reader(self._hermes_home, patience_s=2, record_init_error=False) as store:
            row = store.sessions.get(session_id)
            return str(row.cwd) if row is not None and row.cwd else None

    def _only_additions(self, built_in: dict[str, list]) -> None:
        """Up to 0.33 web_tools and known_tools held the whole list, the plugin's part included, and replaced it. Now they only add:
        what the plugin lists itself is taken out once, so that a later version's list reaches this user too."""
        for key, own in built_in.items():
            value = self._get_config(key, None)
            if isinstance(value, list) and any(v in own for v in value):
                try:
                    self._set_config(key, [v for v in value if v not in own])
                except Exception:
                    logger.warning("srtbox: could not tidy the setting %s", key, exc_info=True)

    def ask_seconds(self) -> int:
        """How long a question waits for the user, from the settings: 10 to 590 seconds, 60 when unset or wrong."""
        value = self._get_config("ask_seconds", 60)
        return min(max(int(value), 10), 590) if isinstance(value, (int, float)) and not isinstance(value, bool) else 60

    def history_limit(self) -> int:
        """How many rows each history of a chat keeps (commands, sites, files, searches): 10 to 500, 100 when unset or wrong."""
        value = self._get_config("history_limit", 100)
        return min(max(int(value), 10), 500) if isinstance(value, (int, float)) and not isinstance(value, bool) else 100

    def settings(self) -> Policy:
        return load_policy(self._get_config, self._hermes_home)

    # --- what every chat may do: the same settings as in config.yaml, changed from the panel ---
    def _setting(self, key: str) -> list[str]:
        value = self._get_config(key, []) or []
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            raise PolicyError(f"{key} must be a list of strings; fix it in config.yaml first")
        return list(value)

    def _save(self, lists: dict[str, list[str]]) -> None:
        for key, value in lists.items():
            if value != self._setting(key):
                self._set_config(key, value)
        self._rights_changed("")

    def set_common_folder(self, raw: str, mode: str, exact: bool = False) -> Path:
        """mode: ro, rw or none. exact: see Chats.attach."""
        if mode not in ("ro", "rw", "none"):
            raise PolicyError("mode must be ro, rw or none")
        if mode == "none":
            path = real(os.path.expanduser(raw))  # a folder that is gone or no longer allowed can still be removed
        else:
            path = check_path("folder", raw, self.settings().hidden)
            if exact and str(path) != raw:
                raise PolicyError(f"{raw} leads to {path} now")
            if not path.exists():
                raise PolicyError(f"{path} does not exist")
            if mode == "rw":
                check_writable(path)
        with self._config_lock:
            lists = {k: [v for v in self._setting(k) if real(os.path.expanduser(v.strip())) != path] for k in ("read_paths", "write_paths")}
            if mode != "none":
                lists["read_paths" if mode == "ro" else "write_paths"].append(str(path))
            self._save(lists)
        return path

    def give(self, chat: str, raw: str, mode: str, *, until: float | None = None, everyone: bool = False, project: Path | None = None, exact: bool = False) -> dict:
        """The user opens *raw*: to this chat, or to all of them and so to this one too, whatever it had before."""
        if not everyone:
            grant = self.chats.attach(chat, raw, mode, self.settings().hidden, until=until, project=project, exact=exact)
            self.links.again(grant["path"])
            return grant
        path = self.set_common_folder(raw, mode, exact)
        self.links.again(str(path))
        self.chats.drop(chat, str(path))
        if path == project and mode == "rw":
            self.chats.set_project_mode(chat, "rw")
        return {"id": None, "path": str(path), "mode": mode}

    def set_common_site(self, host: str, verb: str) -> None:
        """verb: allow, deny or rm."""
        if verb not in ("allow", "deny", "rm"):
            raise PolicyError("a site can be allowed, denied or removed")
        host = clean_host(host)
        if verb != "rm":
            check_host(host, verb)
        with self._config_lock:
            lists = {k: [h for h in self._setting(f"{k}_domains") if clean_host(h) != host] for k in ("deny", "allow")}
            if verb != "rm":
                lists[verb].append(host)
            self._save({f"{k}_domains": v for k, v in lists.items()})

    def set_common_trusted(self, host: str, verb: str) -> None:
        if verb not in ("add", "rm"):
            raise PolicyError("a trusted site can be added or removed")
        host = clean_host(host)
        if verb == "add":
            check_trusted(host)
        with self._config_lock:
            sites = [h for h in self._setting("trusted_sites") if clean_host(h) != host] + ([host] if verb == "add" else [])
            self._save({"trusted_sites": sites})

    def set_common_net_mode(self, mode: str) -> None:
        if mode not in NET_MODES:
            raise PolicyError(f"the network mode must be one of {', '.join(NET_MODES)}")
        self._set_config("network_mode", mode)
        self._rights_changed("")

    def set_common_mcp(self, server: Any, mode: str) -> None:
        if mode not in SWITCH:
            raise PolicyError(f"an MCP server can be {', '.join(SWITCH)}")
        with self._config_lock:
            modes = self._get_config("mcp_modes", None)
            # Hermes merges a mapping into the saved one, so a name left out would stay: "approve" is written out too.
            self._set_config("mcp_modes", {**(modes if isinstance(modes, dict) else {}), server.name: {"mode": mode, "id": server.id}})
        self._rights_changed("")

    def set_safe_mcp(self, server: Any, safe: bool) -> None:
        if safe and not server.known:
            raise PolicyError(f"the program or address of {server.name} is not known, so it cannot be trusted")
        with self._config_lock:
            known = self._get_config("safe_mcp", None)
            # As with mcp_modes, a name left out would stay, so "not safe" is written out too.
            self._set_config("safe_mcp", {**(known if isinstance(known, dict) else {}), server.name: {"safe": safe, "id": server.id}})
        self._rights_changed("")

    def project_for(self, cwd: str) -> str | None:
        """The project a chat started in *cwd* would get."""
        path = real(os.path.expanduser(cwd)) if cwd else None
        return str(path) if path and path.is_dir() and self.store._eligible(path, self.settings()) else None

    def find_env(self, chat: str) -> SrtboxEnvironment | None:
        return next((e for e in list(self._envs) if chat and e.chat == chat and not e._closed), None)

    def tell(self, chat: str, note: str) -> None:
        """Keep a note for the chat's next terminal command: what happened to its background servers."""
        with self._notes_lock:
            self._notes.setdefault(chat, []).append(note)

    def told(self, chat: str) -> list[str]:
        with self._notes_lock:
            return self._notes.pop(chat, [])

    def hermes_ports(self) -> set[int]:
        """Ports of this computer that Hermes itself talks to or listens on: a local model (base_url in config.yaml or the
        environment), its gateway. A chat's server must never take one: Hermes would talk to it instead, outside the sandbox."""
        found: set[int] = set()

        def scan(value: Any) -> None:
            if isinstance(value, str):
                found.update(int(m[2]) for m in _HOST_PORT.finditer(value) if 0 < int(m[2]) < 65536 and this_machine(m[1]))
            elif isinstance(value, dict):
                for v in value.values():
                    scan(v)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    scan(v)
        try:
            from hermes_cli.config import load_config_readonly
            scan(load_config_readonly())
        except Exception:
            logger.debug("srtbox: could not read Hermes' config for its ports", exc_info=True)
        scan(dict(os.environ))
        try:
            found.update(port for port, (_, hermes) in listeners().items() if hermes)
        except OSError:
            pass
        return found

    def listenable(self, ports: list[int]) -> list[int]:
        """The server ports a command gets in its profile: never one of Hermes'."""
        if not ports:
            return []
        hermes = self.hermes_ports()
        return [p for p in ports if p not in hermes and p >= 1024]

    def serves(self, chat: str, port: int) -> bool:
        """Is a process of this chat the server on this port of this computer?"""
        envs = self.envs_of(chat)
        pids = pids_on(port)
        return any(owns(pid) for env in envs for owns in (env._owner(),) for pid in pids)

    def envs_of(self, chat: str) -> list[SrtboxEnvironment]:
        """A chat's subagents have environments of their own."""
        return [e for e in list(self._envs) if chat and e.chat == chat and not e._closed]

    def jobs(self, chat: str) -> list[dict]:
        return [job for env in self.envs_of(chat) for job in env.jobs()]

    # --- what commands printed, by the id of the run ---
    def keep_output(self, chat: str, run: str, source: Any) -> None:
        """source: what Hermes collects of a command, or (folder, log file) of a background one."""
        with self._outputs_lock:
            self._outputs[run] = (chat, source)
            while len(self._outputs) > _KEEP_OUTPUTS:
                self._outputs.pop(next(iter(self._outputs)))

    def _source(self, chat: str, run: Any) -> Any:
        kept = self._outputs.get(run) if isinstance(run, str) else None
        if kept is not None:
            return kept[1] if kept[0] == chat else None
        # A background one is on disk, so it outlives a restart: the chat's history knows where.
        more = next((m for c in self.commands.of(chat) if (m := c.get("more") or {}).get("run") == run and run), {})
        return (more["folder"], more["log"]) if more.get("log") and more.get("folder") else None

    def has_output(self, chat: str, run: Any) -> bool:
        source = self._source(chat, run)
        return live.exists(self.store.chats / source[0] / "tmp", source[1]) if isinstance(source, tuple) else source is not None

    def output(self, chat: str, run: Any) -> tuple[str, str] | None:
        """What this run has printed so far, and a mark that changes with it. None: not kept. Raises OSError."""
        source = self._source(chat, run)
        if source is None:
            return None
        try:
            return live.tail(self.store.chats / source[0] / "tmp", source[1]) if isinstance(source, tuple) else live.captured(source)
        except FileNotFoundError:  # not made yet, or cleared away
            return "", ""

    def exit_code(self, chat: str, run: Any) -> str | None:
        """How a run ended, as far as it is known."""
        source = self._source(chat, run)
        if isinstance(source, tuple):
            return live.exit_code(self.store.chats / source[0] / "tmp", source[1])
        return next((c["reason"] for c in self.commands.of(chat) if (c.get("more") or {}).get("run") == run and run), None)

    def forget_outputs(self, chat: str, but: set[str] = frozenset()) -> None:
        with self._outputs_lock:
            for run in [r for r, (c, _) in self._outputs.items() if c == chat and r not in but]:
                del self._outputs[run]

    def stop_jobs(self, chat: str, ident: int | None = None) -> int:
        return sum(env.stop_jobs() if ident is None else env.stop_job(ident) for env in self.envs_of(chat))

    def on_session_delete(self, session_id: str = "", reason: str = "", deleted_ids: Any = None, **_: Any) -> None:
        if reason == "archive":  # only hidden: it can come back, with the rights it had
            return
        ids = list(deleted_ids or [session_id])
        for chat in self.chats.forget(ids):
            audit.record("deleted", chat)
            self.store.forget_pages(chat)
            self.denials.forget(chat)
            self.visits.forget(chat)
            self.opened.forget(chat)
            self.commands.forget(chat)
            self.forget_outputs(chat)
            self.searches.forget(chat)
            self.asker.forget(chat)
            for env in self.envs_of(chat):
                env.cleanup()
        self.store.forget(ids)

    def project_siblings(self, chat: str, project: Path | None) -> list[str]:
        """Other folders of the Hermes project this chat belongs to. Hermes opens a chat in one of them only."""
        if project is None:
            return []
        try:
            from hermes_cli import projects_db
            if not projects_db.projects_db_path().is_file():
                return []
            with projects_db.connect_closing() as conn:
                groups = [[real(f.path) for f in p.folders] for p in projects_db.list_projects(conn)]
        except Exception:
            logger.debug("srtbox: could not read Hermes projects", exc_info=True)
            return []
        policy, out = self.chats.effective(chat, self.settings()), []
        for path in dict.fromkeys(p for g in groups if project in g for p in g if p != project):
            if not policy.visible(path, project, None) and self.asker._candidates(path, "ro"):
                out.append(str(path))
        return out

    def places(self, chat: str) -> tuple[Path | None, Path | None] | None:
        """The chat's own folders; None while they are unknown."""
        env = self.find_env(chat)
        if env is not None:
            return env.workspace, env.scratch
        from agent.runtime_cwd import scoped_session_cwd
        if not scoped_session_cwd():
            return None
        project = self.project_for(scoped_session_cwd())  # what the first command will pin
        return (Path(project) if project else None), None

    def locate(self, chat: str, raw: str) -> Path | None:
        path = Path(os.path.expanduser(raw))
        if not path.is_absolute():
            env = self.find_env(chat)
            if env is None:
                return None
            path = Path(env.cwd) / path
        return real(path)

    def with_pages(self, chat: str, policy: Policy) -> Policy:
        """The chat may read its copies of files Hermes gave it, and the folders of the skills it loaded, whatever its rights:
        it was given them already."""
        if not chat:
            return policy
        pages, skills = self.store.pages_of(chat), self.skills_of(chat)
        extra = [*([pages] if pages.is_dir() else []), *skills]
        return replace(policy, read=(*policy.read, *extra)) if extra else policy

    def open_skill(self, chat: str, folder: Path) -> None:
        """skill_view loaded this skill in the chat: its folder opens for reading, for as long as the chat lives."""
        leads = real(folder)  # the sandbox takes real paths only; a skill may be a link to a folder elsewhere
        listed = self._skill_entries(chat)
        if any(e["real"] == str(leads) for e in listed):
            return
        target = self.store.skills_list(chat)
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps([*listed, {"path": str(folder.absolute()), "real": str(leads)}]), "utf-8")
        tmp.replace(target)
        audit.record("opened", chat, kind="skill", target=str(folder))

    def _skill_entries(self, chat: str) -> list[dict]:
        try:
            listed = json.loads(self.store.skills_list(chat).read_text("utf-8"))
        except (OSError, ValueError):
            return []
        return [e for e in listed if isinstance(e, dict) and isinstance(e.get("path"), str) and isinstance(e.get("real"), str)] \
            if isinstance(listed, list) else []

    def skills_of(self, chat: str) -> list[Path]:
        """Checked again on every read: still a skill folder of Hermes, still leading where it led."""
        try:
            roots = skill_roots()
        except Exception:
            return []
        out = []
        for e in self._skill_entries(chat):
            path, leads = Path(e["path"]), Path(e["real"])
            if is_skill_folder(path, roots) and real(path) == leads and leads.is_dir():
                out.append(leads)
        return out

    def keep(self, chat: str, source: Path) -> Path | None:
        """Copy a file Hermes gave this chat from its own folders to the chat's copies, whole; None when it cannot or is too
        large. The copies go when the chat is deleted."""
        try:
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                info = os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > _COPY_BYTES:
                    return None
                copy = self.store.copy_place(chat, source)
                copy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                copy.unlink(missing_ok=True)
                out = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(out, "wb") as w:
                    while block := f.read(1 << 20):
                        w.write(block)
            return copy
        except OSError:
            logger.warning("srtbox: could not copy %s for the chat", source, exc_info=True)
            return None

    def seed_cwd(self, chat: str, task_id: str) -> None:
        """Hermes resolves a relative file path against the session's recorded folder, and records one only after a terminal
        command; before that it takes terminal.cwd, the home folder, which the sandbox closes. A chat without a project
        gets its own folder recorded first, the one its commands will start in."""
        from tools.terminal_tool import _resolve_container_task_id, record_session_cwd, session_cwd_key, tool_session_cwd
        if not task_id or tool_session_cwd(task_id):
            return
        env = self.find_env(chat)
        if env is not None:
            folder = env.start_dir
        else:
            places = self.places(chat)
            if places is None or places[0] is not None:
                return  # a project: Hermes' folder is right, or unknown yet
            folder = self.store.scratch_of(_resolve_container_task_id(task_id)) / "work"  # where its environment will start
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        record_session_cwd(session_cwd_key(task_id), str(folder))

    def own_folder(self, chat: str) -> Path | None:
        """Where the chat may make files of its own: its project if writable, else its own folder. None before it ran anything."""
        env = self.find_env(chat)
        if env is None:
            return None
        if env.workspace is not None and self.may_write(chat, env.workspace):
            return env.workspace
        return env.scratch / "work"

    def write_hint(self, chat: str, path: Path) -> str:
        """For a refused write: where the agent's own files go instead, unless that is where it wrote."""
        folder = self.own_folder(chat)
        if folder is None or _inside(path, folder):
            return ""
        return f" Files of your own (scripts, notes, results) go to {folder}: use full paths there."

    def home_hint(self, chat: str, path: Path, mode: str = "ro") -> str | None:
        """Hermes tells a chat without a project that it works in the home folder; the agent then looks and writes there first."""
        home = real(Path.home())
        if path != home and not (mode == "rw" and _nearest(path) == home):
            return None
        env = self.find_env(chat)
        if env is not None:
            where = f". This chat works in {env.start_dir}" + ("" if env.workspace else ", its own folder: it has no project")
        else:
            project = (self.places(chat) or (None, None))[0]
            where = f". This chat works in {project}" if project else ". This chat works in its own folder: run `pwd` in the terminal to see it"
        return f"the home folder is never open to a chat{where}"

    def temp_hint(self, path: Path, mode: str, scratch: Path | None) -> str | None:
        """Hermes tells the model to keep temporary files in its scratch folder, and models reach for /tmp: both are closed,
        and the chat has a temp folder of its own. Say so instead of asking the user about it."""
        hermes = any(_inside(path, real(h / "cache" / "scratch")) for h in {self._hermes_home, Path.home() / ".hermes"})
        if not hermes and not (mode == "rw" and _inside(path, Path("/private/tmp"))):
            return None
        where = f"$TMPDIR ({scratch / 'tmp'})" if scratch else "$TMPDIR (run `echo $TMPDIR` in the terminal to see it)"
        return f"keep temporary files in {where}, this chat's own temp folder"

    def closed(self, chat: str, path: Path, mode: str) -> bool:
        """Would the sandbox refuse this path, and is it one the user could open?"""
        places = self.places(chat)
        if places is None:
            return False  # the sandbox answers
        policy = self.with_pages(chat, self.chats.effective(chat, self.settings()))
        if not policy.visible(path, *places):
            return True
        return mode == "rw" and not policy.writable(path, *places) and not policy.writable(path, None, self.store.chats) and any(
            h in path.parents for h in policy.hidden)

    def guarded(self, chat: str, path: Path) -> bool:
        """Closed for writing only while the chat is marked as having read web content."""
        policy = self.chats.effective(chat, self.settings())
        return policy.guarded(path, policy._rules((self.places(chat) or (None, None))[0])[1])

    def may_write(self, chat: str, path: Path) -> bool:
        return self.chats.effective(chat, self.settings()).writable(path, *(self.places(chat) or (None, None)))

    def active(self) -> bool:
        try:
            from tools.terminal_tool import _session_scope
            return _session_scope().env_type == self.name
        except Exception:
            return True

    @functools.cached_property
    def _auto_node(self) -> str | None:
        return find_node(hermes_root=self._hermes_home)

    def _node(self) -> str | None:
        configured = str(self._get_config("node_path", "") or "")
        return find_node(configured) if configured else self._auto_node

    def new_broker(self, on_violation: Callable[[str, str], None] | None = None, on_ask: Callable[[dict], dict] | None = None,
                   on_connect: Callable[[str], None] | None = None) -> BrokerClient:
        node = self._node()
        if node is None:
            raise BrokerError("node 22.12 or newer was not found; set node_path in the plugin settings")
        return BrokerClient(node, self._data / "broker.log", on_ask=on_ask, on_violation=on_violation, on_connect=on_connect)

    def close_all(self) -> None:
        for env in list(self._envs):
            env.cleanup()

    @property
    def description(self) -> str:
        return "Run commands and file tools in Anthropic's sandbox-runtime: home hidden, granted folders only, network off by default."

    @property
    def env_description(self) -> str:
        return "a macOS sandbox (only granted folders are visible; network may be closed)"

    @property
    def default_cwd(self) -> str | None:
        return str(self.store.chats)  # nobody's project: the chat then starts in its private folder

    def _problem(self) -> str | None:
        if sys.platform != "darwin":
            return "srtbox works on macOS only"
        if not (ROOT / "node_modules" / "@anthropic-ai" / "sandbox-runtime").is_dir():
            return f"srt is not installed: run ./install.sh or npm ci in {ROOT}"
        try:
            self.settings()
        except PolicyError as exc:
            return f"settings: {exc}"
        return None

    def is_available(self) -> bool:
        return self._problem() is None

    def probe(self) -> tuple[str, str]:
        problem = self._problem()
        return ("needs_setup", problem) if problem else ("ready", "")

    def doctor_checks(self) -> list[tuple[bool, str, str]]:
        problem, node = self._problem(), self._node()
        return [(problem is None, "srtbox backend", problem or "ready"), (node is not None, "srtbox node", node or "22.12+ not found")]

    def setup_instructions(self) -> list[str]:
        return ["Nothing to set: a chat may write to the folder it was opened in."]

    def create_environment(self, *, cwd: str, timeout: int, task_id: str = "default", image=None, container_config=None, **kwargs):
        # The folder the user opened the chat in. Hermes hands it to `local` only; *cwd* is the backend default or
        # wherever the model has moved since.
        from agent.runtime_cwd import scoped_session_cwd
        opened = scoped_session_cwd()
        env = SrtboxEnvironment(provider=self, cwd=opened or cwd, timeout=timeout, task_id=task_id or "default", opened=os.path.isabs(opened))
        self._envs.add(env)
        return env
