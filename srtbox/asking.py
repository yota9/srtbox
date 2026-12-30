"""Questions to the user in a Hermes window: may this chat reach a site, a port, a folder? No answer is a refusal."""
from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import audit
from .policy import HIDDEN, LOGS, PolicyError, _inside, check_path, check_writable, clean_host, real
from .ports import listeners, local_port

logger = logging.getLogger(__name__)
REQUEST_CAP = 590  # seconds; Hermes lets a plugin wait for a window at most 600
TEMPORARY = 600
_SECRETS = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", ".config", ".env", "Keychains", ".password-store", ".git-credentials", ".npmrc", ".pypirc"}


def looks_secret(path: Path) -> bool:
    return bool(_SECRETS & set(path.parts)) or path.name.startswith(".env")


class Asker:
    def __init__(self, provider: Any, request: Callable[..., Any] | None):
        self._p, self._request = provider, request
        self._lock = threading.Lock()
        self._refused: dict[tuple, float] = {}
        self._busy: dict[tuple, threading.Lock] = {}

    # --- the question itself ---
    def _ask(self, sessions: list[str], payload: dict) -> dict | None:
        """The window's answer, or None when nobody gave one: no window (a messenger chat), closed, or too late. A chat that waits
        as long as it takes asks again whenever Hermes' own limit for one request runs out, until the user answers."""
        if self._request is None:
            return None
        chat = self._p.chats.resolve(sessions[-1]) if sessions else ""
        patient = bool(chat and self._p.chats.get(chat).get("patient"))
        until = None if patient else time.monotonic() + self._p.ask_seconds()
        for sid in dict.fromkeys(s for s in sessions if s):
            while True:
                left = REQUEST_CAP if until is None else until - time.monotonic()
                if until is not None and left < 5:
                    break
                started = time.monotonic()
                try:
                    answer = self._request(sid, "ask", {**payload, "seconds": None if patient else round(left), "patient": patient},
                                           timeout=min(left, REQUEST_CAP))
                except Exception as exc:
                    if getattr(exc, "reason", "") != "unanswered":
                        logger.warning("srtbox: the question was not shown: %s", exc)
                    # Asked again only when the request ran out its time: an early "unanswered" means no window or a stopped turn.
                    asked_for = min(left, REQUEST_CAP)
                    if patient and getattr(exc, "reason", "") == "unanswered" and time.monotonic() - started >= asked_for * 0.9:
                        continue
                    break
                answer = answer if isinstance(answer, dict) and answer.get("choice") in ("temp", "chat", "all", "deny") else None
                audit.record("answered", self._p.chats.resolve(sid), question=self._brief(payload), choice=(answer or {}).get("choice", "none"),
                             mode=(answer or {}).get("mode"), path=(answer or {}).get("path"))
                return answer
        audit.record("answered", self._p.chats.resolve(sessions[0]) if sessions else "", question=self._brief(payload), choice="none")
        return None

    @staticmethod
    def _brief(payload: dict) -> dict:
        return {k: v for k, v in payload.items() if k in ("kind", "target", "detail", "program", "mode")}

    def _refused_lately(self, key: tuple) -> bool:
        with self._lock:
            return self._refused.get(key, 0) > time.monotonic()

    def _remember(self, key: tuple) -> None:
        with self._lock:
            self._refused = {k: t for k, t in self._refused.items() if t > time.monotonic()} | {key: time.monotonic() + TEMPORARY}

    def forget(self, chat: str) -> None:
        with self._lock:
            self._refused = {k: t for k, t in self._refused.items() if k[0] != chat}

    def _about(self, chat: str) -> dict:
        env = self._p.find_env(chat)
        return {"home": str(Path.home()), "project": str(env.workspace) if env is not None and env.workspace else None, "taint": bool(self._p.chats.get(chat)["taint"])}

    def _once(self, key: tuple) -> threading.Lock:
        with self._lock:
            return self._busy.setdefault(key, threading.Lock())

    # --- sites and ports ---
    def _open_site(self, chat: str, site: str, choice: str) -> None:
        if choice == "all":
            self._p.set_common_site(site, "allow")
            self._p.chats.set_site_off(chat, "allow", clean_host(site), False)
        else:
            self._p.chats.set_net_host(chat, "allow", site, until=time.time() + TEMPORARY if choice == "temp" else None)
        self._p.denials.forget(chat, "net", site)

    @staticmethod
    def _private(host: str) -> bool:
        try:
            return ipaddress.ip_address(host.strip("[]")).is_private
        except ValueError:
            return False

    @classmethod
    def site_name(cls, host: str, port: int) -> str:
        """What is written into the lists of sites."""
        name = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return name if port in (80, 443) and not cls._private(host) else f"{name}:{port}"

    def web(self, chat: str, sessions: list[str], host: str, port: int, detail: str) -> bool | str:
        """The same question for a web tool of Hermes itself. True, or why not."""
        from .web import judge
        site = self.site_name(host, port)
        key = (chat, f"web:{site}")
        with self._once(key):
            now = judge(self._p.chats.effective(chat, self._p.settings()), host, port)
            if now != "ask":
                return now  # answered while this call waited its turn
            if self._refused_lately(key):
                return "the user refused it"
            kind = "device" if self._private(host) else "page"
            answer = self._ask(sessions, {"kind": kind, "target": site, "detail": detail, **self._about(chat)}) if chat else None
            if answer is None:
                return "the user has not allowed it yet"
            if answer["choice"] == "deny":
                self._remember(key)
                return "the user refused it"
            self._open_site(chat, site, answer["choice"])
            return True

    def site(self, chat: str, sessions: list[str], host: str, port: int) -> dict:
        """The broker's question, in manual mode or about a home-network device. Returns its answer."""
        private, site = self._private(host), self.site_name(host, port)
        started = time.monotonic()
        answer = self._ask(sessions, {"kind": "device" if private else "site", "target": site, **self._about(chat)}) if chat else None
        if answer is None:
            # Nobody is there: do not hold the next attempts up for as long again.
            return {"allow": False, "ttl": 300 if time.monotonic() - started > 30 else 30,
                    "reason": f"{site} is not allowed yet; the user can open it in the Permissions panel or with /sandbox net allow {site}, then retry"}
        if answer["choice"] == "deny":
            return {"allow": False, "ttl": TEMPORARY, "reason": f"the user refused access to {site}"}
        self._open_site(chat, site, answer["choice"])
        return {"allow": True, "ttl": 60}

    def port(self, chat: str, sessions: list[str], port: int, listen: bool = False) -> bool:
        """*listen*: a command wants to run a server on this free port, rather than reach a program there."""
        site, key = f"localhost:{port}", (chat, f"localhost:{port}")
        with self._once(key):
            policy = self._p.chats.effective(chat, self._p.settings())
            if port in (policy.servers() if listen else policy.ports()):
                return True
            if self._refused_lately(key):
                return False
            program = "" if listen else listeners(port).get(port, ("", False))[0]
            answer = self._ask(sessions, {"kind": "listen" if listen else "port", "target": site, "program": program, **self._about(chat)})
            if answer is None:
                return False
            if answer["choice"] == "deny":
                self._remember(key)
                return False
            (self._p.chats.set_serve(chat, "add", port, until=time.time() + TEMPORARY if answer["choice"] == "temp" else None) if listen
             else self._open_site(chat, site, answer["choice"]))
            return True

    # --- what a chat may learn about this Mac ---
    def mac(self, chat: str, sessions: list[str], kind: str, command: str = "") -> bool | str:
        """True, or why not. Asked once in a chat: the answer becomes its mode, and no answer is not asked about again."""
        with self._once((chat, f"mac:{kind}")):
            mode = self._p.chats.mac(chat, kind) if chat else "off"
            if mode != "approve":
                return True if mode == "on" else "it is off in this chat"
            if kind in self._p.chats.get(chat)["mac_asked"]:
                return "the user has not allowed it yet"
            answer = self._ask(sessions, {"kind": "mac", "target": kind, "detail": command, **self._about(chat)})
            if self._p.chats.mac(chat, kind) != "approve":  # moved in the panel meanwhile
                return self._p.chats.mac(chat, kind) == "on" or "it is off in this chat"
            if answer is None:
                self._p.chats.mac_unanswered(chat, kind)
                return "the user has not allowed it yet"
            if answer["choice"] != "chat":
                self._p.chats.set_mac(chat, kind, "off")
                return "the user refused it"
            self._p.chats.set_mac(chat, kind, "on")
            return True

    # --- files ---
    def _candidates(self, path: Path, mode: str) -> list[dict]:
        """What can be opened for this path: the file alone, or its folder. Nothing that holds the whole home folder."""
        hidden, out = self._p.settings().hidden, []
        while not path.exists() and path != path.parent:
            path = path.parent
        for p in ([path] if path.is_dir() else [path, path.parent]):
            try:
                found = check_path("folder", str(p), hidden)
                if mode == "rw":
                    if any(_inside(found, h) for h in LOGS):
                        continue
                    check_writable(found)
            except PolicyError:
                continue
            # System files are readable anyway, and not ours to make writable.
            if any(_inside(found, h) and (found != h or h in LOGS) for h in (*HIDDEN, real(Path.home()))):
                out.append({"path": str(found), "folder": found.is_dir()})
        return out

    def files_note(self, chat: str) -> str:
        """For the agent, after a refusal: why nobody was asked."""
        return (" The user has turned off questions about files in this chat: anything not open is refused at once. If the task needs it, "
                "say which path and why, and let the user open it.") if self._p.chats.refuses_files(chat) else ""

    def files(self, chat: str, sessions: list[str], path: Path, mode: str) -> dict | None:
        """The grant the user gave, or None."""
        key = (chat, str(path), mode)
        with self._once(key):
            env = self._p.find_env(chat)
            if env is not None:
                policy = self._p.chats.effective(chat, self._p.settings())
                if (policy.writable if mode == "rw" else policy.visible)(path, env.workspace, env.scratch):
                    return {"path": str(path), "mode": mode}  # opened while this call waited its turn
            options = self._candidates(path, mode)
            if not chat or not options or self._p.chats.refuses_files(chat) or self._refused_lately(key):
                return None
            answer = self._ask(sessions, {"kind": "files", "target": str(path), "options": options, "mode": mode,
                                          "secret": looks_secret(path), **self._about(chat)})
            if answer is None:
                return None
            if answer["choice"] == "deny":
                self._remember(key)
                return None
            chosen, given = answer.get("path"), answer.get("mode")
            if chosen not in [o["path"] for o in options] or given not in ("ro", "rw"):
                raise PolicyError("the window answered with a folder that was not offered")
            try:
                # exact: the window may have waited for minutes, and something else may stand under this name by now.
                self._p.give(chat, chosen, given, until=time.time() + TEMPORARY if answer["choice"] == "temp" else None,
                             everyone=answer["choice"] == "all", project=(self._p.places(chat) or (None,))[0], exact=True)
            except PolicyError as exc:
                logger.warning("srtbox: %s was not opened: %s", chosen, exc)
                return None
            self._p.denials.forget(chat, "file", str(path))
            return {"path": chosen, "mode": given}
