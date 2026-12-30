"""Plugin settings → what a chat may touch. Phase 2: one policy for all chats, from config.yaml."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .ports import listeners, local_port, this_machine

NET_MODES = ("off", "all", "blacklist", "whitelist", "manual")


_libc = ctypes.CDLL(None)
_libc.realpath.restype, _libc.realpath.argtypes = ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_char_p]
_DATA = "/System/Volumes/Data"  # the disk's own name for what is seen at /


def _spelled(path: str) -> str | None:
    """An existing path as the disk spells it, or None."""
    found = ctypes.create_string_buffer(4096)
    return os.fsdecode(found.value) if _libc.realpath(os.fsencode(path), found) else None


def real(path: Path | str) -> Path:
    """The one spelling of a path: links followed, and letters as on the disk. macOS does not tell /users from /Users, and
    Path.resolve() leaves such a path as written, so comparing it would not notice the home folder. What does not exist yet
    keeps its own name under the folder that does. The broker does the same with realpathSync.native."""
    path = Path(path).resolve()
    at, rest = path, []
    while (found := _spelled(str(at))) is None and at != at.parent:
        rest.append(at.name)
        at = at.parent
    found = found or str(at)
    if found.startswith(_DATA + "/"):
        try:
            if os.path.samefile(found, found[len(_DATA):]):
                found = _spelled(found[len(_DATA):]) or found
        except OSError:
            pass
    return Path(found, *reversed(rest))


def _temp_folder() -> Path | None:
    """Where macOS programs of this user keep temporary files."""
    try:
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(out).resolve() if out.startswith("/") and len(Path(out).parts) > 3 else None


_TEMP = _temp_folder()
# The user's own folder among /private/var/folders: T (temporary files), C (services' caches), 0 and X (their data).
_USER_DIR = _TEMP.parent if _TEMP else None
# Other people's homes, external disks and other programs' temporary files and caches stay hidden unless granted. The broker
# hides our own home itself.
# What a chat may learn about this Mac, each kind on its own: on, approve (asks once) or off. The broker closes them (MAC in
# broker.mjs).
MAC = ("programs", "usb", "notifications", "keychain")
# Logs and crash reports tell what was done on this Mac: hidden like the folders below, open by a grant like them.
LOGS = (Path("/Library/Logs"), Path("/private/var/log"))
HIDDEN = (Path("/Users"), Path("/Volumes"), Path("/private/tmp"), *([_USER_DIR] if _USER_DIR else []), *LOGS)
# The compilers' index of installed SDKs lives among those temporary files; without it every compiler call is slow.
_ALWAYS_READ = tuple([_TEMP / "xcrun_db"] if _TEMP else [])
# What a command sees without any grant, so that installed tools work. A chat may hide the first kind; without the second
# no command starts at all.
# Apple's compilers belong to the second kind: when git cannot see them, macOS offers the user to install them again.
_XCODE = Path("/var/db/xcode_select_link").resolve()
SYSTEM = tuple(p for p in map(Path, ("/Applications", "/opt/homebrew", "/usr/local")) if p.is_dir() and p not in _XCODE.parents)
MACOS = tuple(map(Path, ("/System", "/Library", "/usr", "/bin", "/sbin", "/etc", *(["/Applications"] if Path("/Applications") in _XCODE.parents else []))))
_STALE_SECONDS = 14 * 86400


class PolicyError(ValueError):
    """A setting cannot be honoured. Commands are refused until it is fixed."""


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def linked(raw: str, path: Path) -> bool:
    """Does *raw* lead to *path*, its real path, through a link? Then its name says nothing about what it opens."""
    plain = lambda p: unicodedata.normalize("NFC", str(p)).casefold()  # the disk tells neither letter case nor these forms apart
    return plain(os.path.normpath(raw)) != plain(path)


def check_path(field: str, raw: str, hidden: tuple[Path, ...]) -> Path:
    """The rules every grant obeys, from the settings or from /sandbox. Returns the real path."""
    path = Path(os.path.expanduser(raw.strip()))
    if not path.is_absolute():
        raise PolicyError(f"{field}: {raw} is not an absolute path")
    path, home = real(path), real(Path.home())
    if _inside(home, path):
        raise PolicyError(f"{field}: {raw} contains your home folder")
    if any(_inside(path, h) or _inside(h, path) for h in hidden if h not in (*HIDDEN, home)):
        raise PolicyError(f"{field}: {raw} would open Hermes' own files")
    return path


# The broker refuses every command of a chat that may write to one of these, so such a grant is refused at once.
_PROTECTED = (".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".profile", ".ripgreprc",
              ".mcp.json", ".git/config", ".vscode", ".idea", ".claude/commands", ".claude/agents", ".git/hooks")
# The same deeper in .git: submodules and worktrees keep their own, and commondir names another folder to take them from.
_PROTECTED_GIT = re.compile(r"/\.git/(.*/)?(config|config\.worktree|commondir|hooks)/")


def check_writable(path: Path) -> None:
    if set(str(path)) & set("*?[]{}"):
        raise PolicyError(f"{path}: a writable folder's path cannot contain * ? [ ] {{ }}")
    full = f"{path}/".lower()
    if any(f"/{n}/" in full for n in _PROTECTED) or _PROTECTED_GIT.search(full) or path.name.lower() == ".git" and path.is_file():
        raise PolicyError(f"{path} can start programs outside the sandbox, so it can be opened for reading only")


_HOST = re.compile(r"(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]{2,}(:\d{1,5})?|(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?|\[[0-9a-f:.]+\](:\d{1,5})?")


def clean_host(raw: str) -> str:
    """One spelling per site, so that allowing and removing meet."""
    host = raw.strip().lower()
    host = re.sub(r"\.(?=:\d+$)|\.$", "", host)  # example.com. is example.com, as the broker reads it
    port = local_port(host)
    return f"localhost:{port}" if port else host


def site_matches(host: str, pattern: str) -> bool:
    """example.com is that site only; *.example.com its subdomains, not itself (as srt reads its lists)."""
    host, pattern = host.strip().lower().rstrip("."), clean_host(pattern)
    return host.endswith(pattern[1:]) and host != pattern[2:] if pattern.startswith("*.") else host == pattern


def check_trusted(host: str) -> None:
    """A site whose text is trusted: a name, or *.name with at least two parts. A port of this machine brings nothing from outside."""
    if local_port(host):
        raise PolicyError("a port of this machine needs no trust: commands reaching it do not mark the chat")
    check_host(host, "allow")
    if re.search(r":\d+$", host):
        raise PolicyError(f"trust names a site, without a port: {re.sub(r':\d+$', '', host)}")


def check_host(host: str, field: str) -> None:
    """Caught here so a typo is refused at once; the broker checks again and would refuse every command."""
    if field == "allow" and (port := local_port(host)):
        try:
            hermes = listeners(port).get(port, ("", False))[1]
        except OSError as exc:
            raise PolicyError(str(exc)) from exc
        if hermes:
            raise PolicyError(f"port {port} belongs to Hermes itself and cannot be opened")
        return
    if field == "allow" and host in ("localhost", "127.0.0.1", "[::1]"):
        raise PolicyError("name the port too, for example localhost:8080")
    if not _HOST.fullmatch(host) or (field == "allow" and host.startswith("*.") and host.count(".") < 2):
        raise PolicyError(f"{host} is not a site name like example.com or *.example.com")
    bare = host[:host.index("]") + 1] if host.startswith("[") and "]" in host else re.sub(r":\d{1,5}$", "", host)  # without its port
    if field == "allow" and (re.match(r"(.*\.)?localhost(:|$)", host) or this_machine(re.sub(r"^\*\.", "", bare))):
        raise PolicyError(f"{host} points at this machine and cannot be allowed")


@dataclass(frozen=True)
class Policy:
    read: tuple[Path, ...]
    write: tuple[Path, ...]
    net: dict[str, Any]
    hidden: tuple[Path, ...]
    code: tuple[Path, ...] = ()
    own: frozenset[Path] = frozenset()  # paths this chat has a rule of its own for
    project_ro: bool = False
    guard: tuple[str, ...] = ()  # names closed for writing in every writable folder, while the chat is marked
    serve: tuple[int, ...] = ()  # ports of this computer where the chat may run a server
    mac: frozenset[str] = frozenset()  # the kinds of MAC open to its commands

    def _rules(self, workspace: Path | None) -> tuple[list[Path], list[Path], list[Path]]:
        """(readable, writable, those of the readable that stay read-only inside a writable one)"""
        read, write = list(self.read), list(self.write)
        if workspace and not self.project_ro:
            write.insert(0, workspace)
        elif workspace and workspace not in self.own:
            write = [w for w in write if w != workspace]  # "only read" in this chat beats what all chats may do
            read.append(workspace)
        locked = [r for r in dict.fromkeys(read) if r not in write and any(_inside(r, w) for w in write)]
        return read, list(dict.fromkeys(write)), locked

    def fs(self, workspace: Path | None, scratch: Path) -> dict[str, list[str]]:
        read, write, locked = self._rules(workspace)
        read += [p for p in _ALWAYS_READ if p.is_file() and not p.is_symlink()]
        return {"allowRead": [str(p) for p in read], "allowWrite": [str(p) for p in write], "denyRead": [str(p) for p in self.hidden],
                "denyWrite": [str(p) for p in self.code], "locked": [str(p) for p in locked], "scratch": [str(scratch)]} | ({"guard": list(self.guard)} if self.guard else {})

    def broker_net(self) -> dict[str, Any]:
        """Ports of this machine do not go through the proxy; each command gets them in its own sandbox profile."""
        return {**self.net, "allow": [h for h in self.net["allow"] if not local_port(h)]}

    def ports(self) -> list[int]:
        return [] if self.net["mode"] == "off" else sorted({p for h in self.net["allow"] if (p := local_port(h))})

    def servers(self) -> list[int]:
        """Ports where the chat may listen. Apart from ports(): reaching a program of the user is not taking its place."""
        return [] if self.net["mode"] == "off" else sorted(set(self.serve))

    def writable(self, path: Path, workspace: Path | None, scratch: Path | None) -> bool:
        _, write, locked = self._rules(workspace)
        if scratch and _inside(path, scratch):
            return True
        depth = lambda roots: max((len(r.parts) for r in roots if _inside(path, r)), default=0)
        return depth(write) > depth(locked) and not self.guarded(path, write)  # the nearest rule wins

    def guarded(self, path: Path, roots: list[Path] | None = None) -> bool:
        """Is *path* one of the names closed while the chat is marked, inside a writable folder?"""
        for root in roots if roots is not None else self.write:
            if self.guard and _inside(path, root):
                rel = ("/" + path.relative_to(root).as_posix() + "/").lower()  # the disk does not tell AGENTS.md from Agents.md
                for name in (n.lower() for n in self.guard):
                    parts = name.split("/")
                    # The name itself or anything in it; or a folder on its way, which the sandbox will not let be made either.
                    if f"/{name}/" in rel or any(rel.endswith(f"/{'/'.join(parts[:k])}/") for k in range(1, len(parts))):
                        return True
        return False

    def visible(self, path: Path, workspace: Path | None, scratch: Path | None) -> bool:
        """May a command start in *path*? Paths outside the hidden trees are readable anyway."""
        if any(_inside(path, p) for p in (*self.read, *self.write, *(p for p in (workspace, scratch) if p))):
            return True
        return not any(_inside(path, h) for h in self.hidden)


def _plugin_code(hermes: tuple[Path, ...]) -> tuple[Path, ...]:
    """Folders whose code Hermes itself runs, outside any sandbox: this plugin with its broker, and every plugin linked
    in from a checkout. With ~/src as a project folder a chat could otherwise rewrite its own sandbox."""
    own = real(__file__).parent.parent
    # Its own repository, and the one around it: the user's other plugins, skills and the script that installs them.
    found = [own, *([own.parent] if (own.parent / ".git").exists() else [])]
    for home in hermes:
        for sub in ("plugins", "desktop-plugins", "hooks", "skills"):
            try:
                found += [real(p) for p in (home / sub).iterdir() if p.is_symlink()]
            except OSError:
                continue
    return tuple(p for p in dict.fromkeys(found) if p.exists())


def common_net_mode(get_config: Callable[..., Any]) -> str:
    mode = get_config("network_mode", None)
    mode = "off" if mode is False else mode or "manual"  # YAML reads a bare `off` as false
    if mode not in NET_MODES:
        raise PolicyError(f"network_mode must be one of {', '.join(NET_MODES)}")
    return mode


def common_mac(get_config: Callable[..., Any], kind: str) -> str:
    """on, approve or off in all chats, for a kind of MAC."""
    value = get_config(f"mac_{kind}", None)
    value = "on" if value is True else "off" if value is False else "approve" if value is None else value  # YAML reads bare on/off as booleans
    return value if value in ("on", "approve", "off") else "off"


def load_policy(get_config: Callable[..., Any], hermes_home: Path) -> Policy:
    home = real(Path.home())
    # A profile's home may lie inside ~/.hermes or outside the home folder altogether: hide both.
    hermes = tuple(dict.fromkeys((real(hermes_home), real(home / ".hermes"))))

    hidden = (*HIDDEN, home, *hermes)

    def strings(key: str) -> list[str]:
        value = get_config(key, []) or []
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v.strip() for v in value):
            raise PolicyError(f"{key} must be a list of strings")
        return [v.strip() for v in value]

    mac = frozenset(k for k in MAC if common_mac(get_config, k) == "on")

    def paths(key: str) -> tuple[Path, ...]:
        return tuple(dict.fromkeys(check_path(key, raw, hidden) for raw in strings(key)))

    net = {"mode": common_net_mode(get_config), "allow": [clean_host(h) for h in strings("allow_domains")], "deny": [clean_host(h) for h in strings("deny_domains")]}
    for field, key in (("allow", "allow_domains"), ("deny", "deny_domains")):  # the broker would refuse the whole list, and every command
        for host in net[field]:
            if not (field == "allow" and local_port(host)):  # a port is checked when it is used: asking who listens costs time
                try:
                    check_host(host, field)
                except PolicyError as exc:
                    raise PolicyError(f"{key}: {exc}") from None
    return Policy(paths("read_paths"), paths("write_paths"), net,
                  hidden, _plugin_code(hermes), mac=mac)


class ChatStore:
    """Per chat: a private folder the sandbox may write, and a record it cannot reach.

    The record pins the project folder the chat STARTED in. Hermes passes a chat's *current* directory when it
    rebuilds an environment, and the model moves that with ``cd``, so trusting it would let a chat walk into
    another project and receive write access there after the idle timeout.
    """

    def __init__(self, data_dir: Path):
        self.chats, self.records, self.pages, self.skills = data_dir / "chats", data_dir / "records", data_dir / "pages", data_dir / "skills"
        for d in (data_dir, self.chats, self.records, self.pages, self.skills):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.pages = real(self.pages)  # compared with resolved paths
        self._process_pins: dict[str, str | None] = {}

    def pages_of(self, chat: str) -> Path:
        """Copies of the pages Hermes saved for this chat (web_extract keeps a long page in its own cache, which is hidden).
        Keyed by the chat, not by an environment: the chat may not have run a command yet, and its subagents read them too."""
        return self.pages / hashlib.sha256(chat.encode()).hexdigest()[:16]

    def copy_place(self, chat: str, source: Path) -> Path:
        """Where the chat's copy of *source* goes: a folder per source folder, so that two files of one name do not meet."""
        return self.pages_of(chat) / hashlib.sha256(str(real(source.parent)).encode()).hexdigest()[:8] / source.name

    def skills_list(self, chat: str) -> Path:
        """The skills this chat loaded. Not among its copies, which the chat reads and whose names come from elsewhere."""
        return self.skills / f"{hashlib.sha256(chat.encode()).hexdigest()[:16]}.json"

    def forget_pages(self, chat: str) -> None:
        shutil.rmtree(self.pages_of(chat), ignore_errors=True)
        self.skills_list(chat).unlink(missing_ok=True)

    def scratch_of(self, task_id: str) -> Path:
        """The folder of an environment's own files; its commands start in its work folder."""
        return self.chats / hashlib.sha256(task_id.encode()).hexdigest()[:16]

    def open(self, task_id: str, cwd: str, policy: Policy, opened: bool = False) -> tuple[Path | None, Path]:
        scratch = self.scratch_of(task_id)
        key = scratch.name
        scratch.mkdir(mode=0o700, exist_ok=True)
        scratch = real(scratch)
        pinned = self._pin(task_id, key, cwd, policy, opened)
        # The pin remembers the choice; the settings still decide whether it is allowed today.
        if pinned is not None and (not pinned.is_dir() or real(pinned) != pinned or not self._eligible(pinned, policy)):
            pinned = None
        return pinned, scratch

    @staticmethod
    def _eligible(path: Path, policy: Policy) -> bool:
        home = real(Path.home())
        try:
            check_path("project", str(path), policy.hidden)
            check_writable(path)
        except PolicyError:
            return False
        return any(_inside(path, h) and path != h for h in (home, *HIDDEN))

    def _pin(self, task_id: str, key: str, cwd: str, policy: Policy, opened: bool) -> Path | None:
        """opened: *cwd* is the folder the user opened the chat in. Any other origin does not count,
        because Hermes may report a folder that the model chose."""
        shared = not task_id.startswith("session:")  # CLI and cron runs share one id: pin per process only
        record = self.records / f"{key}.json"
        if shared and task_id in self._process_pins:
            value = self._process_pins[task_id]
        elif not shared and record.exists():
            value = json.loads(record.read_text("utf-8"))["workspace"]
        else:
            start = real(os.path.expanduser(cwd or "/"))
            value = str(start) if start.is_dir() and opened and self._eligible(start, policy) else None
        self._process_pins[task_id] = value
        if not shared:
            tmp = record.with_suffix(".tmp")
            tmp.write_text(json.dumps({"task_id": task_id, "workspace": value, "used": int(time.time())}), "utf-8")
            os.replace(tmp, record)
        return Path(value) if value else None

    def pinned(self, session_id: str) -> tuple[bool, str | None]:
        """(has the chat run anything yet, its project folder)"""
        for record in self.records.glob("*.json"):
            try:
                data = json.loads(record.read_text("utf-8"))
                if session_id and data["task_id"].endswith(f":{session_id}"):
                    return True, data["workspace"]
            except (OSError, ValueError, KeyError):
                continue
        return False, None

    def forget(self, session_ids: list[str]) -> None:
        """Deleted chats: drop the record, temp files and cache. Files in `work` may be the user's only copy and stay."""
        for record in self.records.glob("*.json"):
            try:
                task = json.loads(record.read_text("utf-8"))["task_id"]
            except (OSError, ValueError, KeyError):
                continue
            # A desktop chat's key ends in its session id. A messenger's names the conversation there, which goes on.
            if not any(task.endswith(f":{sid}") for sid in session_ids if sid):
                continue
            folder = self.chats / record.stem
            for sub in ("tmp", "cache"):
                shutil.rmtree(folder / sub, ignore_errors=True)
            for empty in (folder / "work", folder):
                try:
                    empty.rmdir()
                except OSError:
                    break
            record.unlink(missing_ok=True)

    def prune(self) -> None:
        """Drop caches, temp files and page copies of chats unused for two weeks. Their `work` folder is the user's and stays."""
        for folder in self.pages.iterdir():
            try:
                if time.time() - max((f.lstat().st_mtime for f in folder.rglob("*")), default=0) > _STALE_SECONDS:
                    shutil.rmtree(folder, ignore_errors=True)
            except OSError:
                continue
        for listed in self.skills.glob("*.json"):
            try:
                if time.time() - listed.stat().st_mtime > _STALE_SECONDS:
                    listed.unlink()
            except OSError:
                continue
        for record in self.records.glob("*.json"):
            try:
                if time.time() - json.loads(record.read_text("utf-8"))["used"] > _STALE_SECONDS:
                    for sub in ("tmp", "cache"):
                        shutil.rmtree(self.chats / record.stem / sub, ignore_errors=True)  # refuses symlinks
            except (OSError, ValueError, KeyError):
                continue
