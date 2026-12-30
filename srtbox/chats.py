"""What the user allowed in each chat, on top of the plugin settings. Only /sandbox (and later the UI) writes here."""
from __future__ import annotations

import copy
import hashlib
import logging
import re
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from . import audit
from .catalog import listed, tool_lists, unknown
from .lang import T
from .policy import MAC, NET_MODES, SYSTEM, Policy, PolicyError, common_mac, common_net_mode, check_host, check_path, check_writable, clean_host, check_trusted, real, site_matches

logger = logging.getLogger(__name__)
_GUARD_NAME = re.compile(r"(?!.*(?:^|/)\.\.?(?:/|$))[\w.-]+(?:/[\w.-]+)*", re.ASCII)  # as broker/src/fspolicy.mjs
SWITCH = ("on", "approve", "off")
EMPTY = {"terminal": None, "host": None, "search": None, "net_mode": None, "allow": [], "deny": [], "files": [], "off": [], "project": None, "until": {}, "taint": None, "taint_seq": 0, "host_seq": 0, "search_seq": 0, "next_id": 1,
         "mcp": {}, "mcp_seq": 0, "mcp_base": 0, "trusted_sites": [],
         "sites_off": [],  # "allow:host", "deny:host", "trusted:host": a site on that list of all chats, ignored in this one
         "mac": {},  # kind of policy.MAC → on, approve or off, where it differs from all chats; an answer to the question is written here
         "mac_asked": [],  # asked about, and nobody answered: not asked again
         "serve": [], "serve_until": {},  # ports where the chat may run a server; apart from "allow", which only lets it connect
         "search_in": None,  # the network mode "search" was chosen under; None once the mode was changed here since, except for "off"
         "quiet": None,  # True: commands are not asked about after web content; the mark, and what else it does, stays. None: as in the settings
         "quiet_mcp": None,  # the same for calls to MCP servers
         "quiet_own": True,  # saved by a version where False means unticked here; before 0.45 it also meant never touched
         "refuse_files": None,  # True: what is not open is refused without a question. None: as in the settings
         "patient": False,  # its questions wait for an answer as long as it takes, instead of closing as a refusal
         "mcp_list": None,  # the MCP servers in the list the model sees: hidden.py
         "instructions": "",  # the user's words for the model, added to every message of the chat
         "instructions_gone": False}  # removed, and the model has not been told: past messages still carry them
# What the user picked in the panel before the chat exists. Not a session id Hermes can issue.
DRAFT = "draft:new"
INSTRUCTIONS_LIMIT = 8000  # characters: they ride every message
_ARMED_FOR = 120  # seconds
# Hermes names a chat "local-<sha256>" when the gateway makes it, and "<YYYYMMDD_HHMMSS>_<hex>" otherwise (the CLI without the
# gateway, the first-run chat, messengers). Anything else (bg_, btw_, cron_, room_, whatever Hermes adds later) starts from the
# strictest rights, not the settings: Hermes does not tell a plugin which chat started a /bg task, and the settings could be
# wider than that chat's rights. What /sandbox gives such a chat applies.
# A "local-" id alone does not mean a person: Hermes also gives one to a cron run, a kanban worker, an API room and another
# agent's request. Its record of the chat says what created it; a creator not listed here is one Hermes added later.
_USUAL = re.compile(r"local-.+|\d{8}_\d{6}_[0-9a-f]{6,32}")
_PEOPLE = frozenset({None, "", "local", "unknown", "cli", "tui", "gui", "desktop", "webui", "acp", "oneshot", "tool"})
_AUTOMATED = frozenset({"cron", "kanban", "a2a", "bot_room"})
_STRICT = {"terminal": "approve", "host": "off", "net_mode": "whitelist", "project": "ro", "quiet": False, "quiet_mcp": False}


def cause(taint: dict) -> str:
    """What marked the chat, for the user. An MCP server may never have been on the web, but its text is as foreign."""
    tool = taint["tool"]
    return T(f"в чате чужой текст ({tool})", f"the chat holds text of others ({tool})") if tool.startswith(("MCP ", "kanban ")) else T(f"чат читал веб ({tool})", f"the chat has read web content ({tool})")


def own_card() -> str:
    """The kanban card this process was started to work on, or "". A subagent and a cron run in there do not own it."""
    try:
        from agent.delegation_context import owned_kanban_task
    except ImportError:  # an older Hermes: then the worker is asked like any other chat
        return ""
    return owned_kanban_task()


class Chats:
    """Keyed by conversation_id, which survives context compression and is shared with subagents.

    The backend and slash commands only know session_id, so the tool hook, which gets both, records the pairs that
    differ. An unknown session is its own new chat: it starts from the settings and inherits nothing.
    """

    def __init__(self, state: Any, get_config: Callable[..., Any], changed: Callable[[str], None] = lambda chat: None,
                 defaults: dict[str, list] | None = None,
                 branched_from: Callable[[str], str | None] = lambda session_id: None,
                 created_by: Callable[[str], str | None] = lambda session_id: None):
        """branched_from: the chat a session was branched from, None if it was not; raises while that cannot be told.
        created_by: what created a session, as Hermes recorded it; LookupError while there is no record."""
        self._state, self._get_config, self._changed, self._branched_from = state, get_config, changed, branched_from
        self._created_by, self._strict = created_by, {}
        self._defaults = {**tool_lists(), **(defaults or {})}
        self._looked: set[str] = set()
        self._lock = threading.RLock()
        self._alias: dict[str, str] = {}
        self._armed: tuple[float, dict] | None = None

    # --- identity ---
    @staticmethod
    def _key(kind: str, ident: str) -> str:
        return f"{kind}.{hashlib.sha256(ident.encode()).hexdigest()[:32]}"

    def note(self, session_id: str, conversation_id: str) -> str:
        """Called by the hook for every tool call; returns the chat's id."""
        if not conversation_id or conversation_id == session_id:
            chat = self.resolve(session_id) if session_id else conversation_id
            self.inherit(chat)
            return chat
        self.inherit(conversation_id)
        if session_id and self._alias.get(session_id) != conversation_id:
            with self._lock:
                self._state.set(self._key("alias", session_id), conversation_id)
                data = self.get(conversation_id)  # forget() keeps the chat while any of its sessions is left
                data["sessions"] = sorted({*(data.get("sessions") or [conversation_id]), session_id})
                self._state.set(self._key("chat", conversation_id), data)
                self._alias[session_id] = conversation_id
        return conversation_id

    def known(self, session_id: str) -> str | None:
        if session_id in self._alias:
            return self._alias[session_id]
        found = self._state.get(self._key("alias", session_id))
        if isinstance(found, str) and found:
            self._alias[session_id] = found
            return found
        return None

    def resolve(self, session_id: str) -> str:
        return (self.known(session_id) or session_id) if session_id else ""

    def strict(self, chat: str) -> bool:
        """Whether the chat starts from the strictest rights: see _USUAL."""
        if not chat or chat == DRAFT:
            return False
        if _USUAL.fullmatch(chat) is None:
            return True
        if chat not in self._strict:
            try:
                creator = self._created_by(chat)
            except LookupError:  # Hermes records an automated run before it starts, so this is a chat it has not saved yet
                return False
            except Exception as exc:  # the call is refused and the next one looks again
                raise PolicyError(f"cannot read what started this chat: {exc}") from exc
            self._strict[chat] = creator in _AUTOMATED or chat.startswith("local-") and creator not in _PEOPLE
        return self._strict[chat]

    def inherit(self, chat: str) -> None:
        """A branch holds a copy of the other chat's messages, so it starts with a copy of its rights, the "read web" mark
        included. After that the two are independent. Asked for wherever a chat is first seen: messengers announce no open."""
        if not chat or chat == DRAFT or chat in self._looked:
            return
        key = self._key("chat", chat)
        if not isinstance(self._state.get(key), dict):
            try:
                parent = self._branched_from(chat)
            except Exception as exc:
                logger.debug("srtbox: where %s comes from is not known yet: %s", chat, exc)
                return
            if parent and parent != chat:
                self._looked.add(chat)  # before the parent: a damaged record may name a circle
                parent = self.resolve(parent)
                self.inherit(parent)
                with self._lock:
                    if not isinstance(self._state.get(key), dict):
                        data = self.get(parent)
                        data.pop("sessions", None)
                        # What was given for ten minutes was given to the other chat.
                        data["files"] = [{k: v for k, v in f.items() if k not in ("until", "after")} | ({"mode": f["after"]} if f.get("until") else {})
                                         for f in data["files"] if not f.get("until") or f.get("after")]
                        data["allow"] = [h for h in data["allow"] if h not in data["until"]]
                        data["until"] = {}
                        data["serve"], data["serve_until"] = [], {}  # a server belongs to the chat that started it
                        self._state.set(key, data)  # also when the other chat has only defaults: later changes there stay there
                self._changed(chat)
        self._looked.add(chat)

    # --- state ---
    def get(self, chat: str) -> dict[str, Any]:
        saved = self._state.get(self._key("chat", chat)) if chat else None
        data = {**copy.deepcopy(EMPTY), **(saved if isinstance(saved, dict) else {})}
        if isinstance(saved, dict) and "quiet_own" not in saved:
            data.update({k: data[k] or None for k in ("quiet", "quiet_mcp")})
        if self.strict(chat):
            data.update({k: v for k, v in _STRICT.items() if data[k] is None})
        # Rights given for ten minutes end here; every reader comes through this function.
        now = time.time()
        # A folder that had a rule of its own before those minutes goes back to it.
        data["files"] = [f if f.get("until", now) >= now else {k: v for k, v in f.items() if k not in ("until", "after")} | {"mode": f["after"]}
                         for f in data["files"] if f.get("until", now) >= now or f.get("after")]
        data["allow"] = [h for h in data["allow"] if data["until"].get(h, now) >= now]
        data["until"] = {h: t for h, t in data["until"].items() if h in data["allow"]}
        data["serve"] = [p for p in data["serve"] if isinstance(p, int) and data["serve_until"].get(str(p), now) >= now]
        data["serve_until"] = {k: t for k, t in data["serve_until"].items() if k in map(str, data["serve"])}
        return data

    def update(self, chat: str, change: Callable[[dict], Any]) -> Any:
        if not chat:
            raise PolicyError("this chat has no session yet; send a message first")
        with self._lock:
            data = self.get(chat)
            result = change(data)
            self._state.set(self._key("chat", chat), data)
        self._changed(chat)
        return result

    # --- a chat's beginning and end ---
    def draft_is_set(self) -> bool:
        data = self.get(DRAFT)
        return any(data[k] for k in ("terminal", "host", "search", "net_mode", "allow", "deny", "files", "off", "mac", "sites_off", "project", "mcp", "trusted_sites",
                                     "patient", "instructions")) or any(data[k] is not None for k in ("quiet", "quiet_mcp", "refuse_files"))

    def open_draft(self, key: str) -> None:
        """key: Hermes' own name for the chat being prepared. It changes with every "New chat", and the rights start over."""
        with self._lock:
            saved = self._state.get(self._key("chat", DRAFT))
            if not isinstance(saved, dict) or saved.get("draft") != key:
                self._state.set(self._key("chat", DRAFT), {"draft": key})

    def clear_draft(self) -> None:
        with self._lock:
            self._state.set(self._key("chat", DRAFT), {"draft": self.get(DRAFT).get("draft")})
            self._armed = None
        self._changed(DRAFT)

    def reset(self, chat: str) -> None:
        """Back to what all chats have. That the chat has read web content is a fact and not a setting, so it stays."""
        def change(d: dict) -> None:
            d.update({k: copy.deepcopy(EMPTY[k]) for k in ("terminal", "host", "search", "net_mode", "allow", "deny", "files", "off", "mac", "mac_asked", "sites_off", "project", "until", "mcp", "trusted_sites", "serve", "serve_until", "patient", "quiet", "quiet_mcp", "refuse_files", "search_in")})
            d["host_seq"] += 1
            d["search_seq"] += 1
            d["mcp_seq"] += 1
            d["mcp_base"] = d["mcp_seq"]
        self.update(chat, change)

    def arm(self) -> None:
        """The user is sending the first message of a new chat: the session created next is that chat."""
        with self._lock:  # a copy: "New chat" pressed right after sending must not take the rights from the chat just sent
            self._armed = (time.monotonic() + _ARMED_FOR, self.get(DRAFT)) if self.draft_is_set() else None

    def adopt(self, session_id: str = "", platform: str = "", reason: str = "", **_: Any) -> None:
        """on_session_open. Hermes holds the chat's first turn until this returns, so no command runs before it."""
        if session_id and reason != "create":  # a branch opens with messages in it
            self.inherit(self.resolve(session_id))
        if not session_id or reason != "create" or platform in ("cli", "tui", "acp"):
            return
        with self._lock:
            armed, self._armed = self._armed, None
            if armed is None or time.monotonic() > armed[0] or self._state.get(self._key("chat", session_id)):
                return
            data = armed[1]
            key = data.pop("draft", None)
            self._state.set(self._key("chat", session_id), data)
            if self.get(DRAFT).get("draft") == key:
                self._state.set(self._key("chat", DRAFT), None)
        self._changed(session_id)
        self._changed(DRAFT)

    def forget(self, session_ids: list[str]) -> list[str]:
        """Deleted sessions take their chat's rights with them, once none of its sessions is left. Returns those chats."""
        gone, ended = {s for s in session_ids if isinstance(s, str) and s}, []
        with self._lock:
            for chat in sorted({self.resolve(s) for s in gone}):
                key = self._key("chat", chat)
                saved = self._state.get(key)
                left = set((saved or {}).get("sessions") or [chat]) - gone
                if left:  # a continuation outlives its first part; without the record it would fall back to the settings
                    self._state.set(key, {**saved, "sessions": sorted(left)})
                    continue
                if saved is not None:
                    self._state.set(key, None)  # Hermes' plugin state has no delete
                ended.append(chat)
                self._looked.discard(chat)
                self._strict.pop(chat, None)
            for sid in gone:
                if self.known(sid):
                    self._state.set(self._key("alias", sid), None)
                self._alias.pop(sid, None)
        for chat in ended:
            self._changed(chat)
        return ended

    # --- switches ---
    def _switch(self, chat: str, name: str, default: str) -> str:
        return self._or_common(self.get(chat)[name], name, default)

    def _or_common(self, own: str | None, name: str, default: str) -> str:
        value = own or self._get_config(f"{name}_mode", default)
        value = {True: "on", False: "off"}.get(value, value)  # YAML reads bare on/off as booleans
        return value if value in SWITCH else "off"

    def terminal(self, chat: str) -> str:
        return self._switch(chat, "terminal", "on")

    def host(self, chat: str) -> str:
        return self._switch(chat, "host", "approve")

    def search(self, chat: str, net_mode: str) -> str:
        """on, approve (each search is asked about) or off. Closed with the network. Where only listed sites are open it is off too, unless
        this chat turned it on while in that mode."""
        if net_mode == "off" or net_mode == "whitelist" and self.get(chat)["search_in"] != "whitelist":
            return "off"
        return self._or_common(self.own_search(chat, net_mode), "search", "on")

    def mac_common(self, kind: str) -> str:
        return common_mac(self._get_config, kind)

    def mac(self, chat: str, kind: str) -> str:
        return self.get(chat)["mac"].get(kind) or ("off" if self.strict(chat) else self.mac_common(kind))

    def set_mac(self, chat: str, kind: str, value: str) -> None:
        """value: on, approve, off, or default for what all chats have. "approve" asks once more."""
        if kind not in MAC or value not in (*SWITCH, "default"):
            raise PolicyError(f"one of {', '.join(MAC)} can be {', '.join(SWITCH)} or default")
        self.update(chat, lambda d: d.update(mac={k: v for k, v in d["mac"].items() if k != kind} | ({} if value == "default" else {kind: value}),
                                             mac_asked=[k for k in d["mac_asked"] if k != kind]))

    def mac_unanswered(self, chat: str, kind: str) -> None:
        self.update(chat, lambda d: d.__setitem__("mac_asked", sorted({*d["mac_asked"], kind})))

    def own_search(self, chat: str, net_mode: str) -> str | None:
        """The chat's own choice, as far as it holds in this network mode. The mode may have changed for all chats since the
        choice; what set_net_mode does about a change here applies then too."""
        data = self.get(chat)
        value, since = data["search"], data["search_in"]
        moved = since is not None and since != net_mode
        return None if moved and (value == "on" or value == "off" and net_mode == "all") else value

    def search_asks(self, chat: str) -> bool:
        return self.search(chat, self.net_mode(chat)) == "approve"

    def net_mode(self, chat: str) -> str:
        own = self.get(chat)["net_mode"]
        return own if own in NET_MODES else common_net_mode(self._get_config)

    def set_switch(self, chat: str, name: str, value: str) -> None:
        known = {"terminal": SWITCH, "host": SWITCH, "search": SWITCH}.get(name)
        if known is None or value not in (*known, "default"):
            raise PolicyError(f"{name} must be {', '.join(known or ())} or default")
        net_mode = self.net_mode(chat) if name == "search" else None

        def change(d: dict) -> None:
            d[name] = None if value == "default" else value
            if name == "host":
                d["host_seq"] += 1  # takes back what was allowed "for this session" or "always" in Hermes' window
            if name == "search":
                d["search_seq"] += 1  # the same for searches
                d["search_in"] = None if value == "default" else net_mode
        self.update(chat, change)

    def set_instructions(self, chat: str, text: str) -> None:
        text = text.strip()
        if len(text) > INSTRUCTIONS_LIMIT:
            raise PolicyError(f"the instructions are {len(text)} characters long; at most {INSTRUCTIONS_LIMIT}")

        def change(d: dict) -> None:
            d["instructions_gone"] = not text and chat != DRAFT and bool(d["instructions"] or d["instructions_gone"])
            d["instructions"] = text
        self.update(chat, change)

    def instructions_removed(self, chat: str) -> bool:
        """Whether the model is still to be told that the instructions are gone; true once."""
        if not self.get(chat)["instructions_gone"]:
            return False

        def change(d: dict) -> None:
            d["instructions_gone"] = False
        self.update(chat, change)
        return True

    def quiet(self, chat: str, what: str = "quiet") -> bool:
        """Whether the questions after web content are off: about commands, or with "quiet_mcp" about MCP servers."""
        own = self.get(chat)[what]
        return own if isinstance(own, bool) else self._get_config("quiet_after_web", False) is True

    def set_quiet(self, chat: str, on: bool, what: str = "quiet") -> None:
        def change(d: dict) -> None:
            d[what] = bool(on)
        self.update(chat, change)

    def refuses_files(self, chat: str) -> bool:
        """Whether files and folders that are not open are refused at once, with no question."""
        own = self.get(chat)["refuse_files"]
        return own if isinstance(own, bool) else self._get_config("refuse_closed_files", False) is True

    def set_refuse_files(self, chat: str, on: bool) -> None:
        def change(d: dict) -> None:
            d["refuse_files"] = bool(on)
        self.update(chat, change)

    def set_patient(self, chat: str, on: bool) -> None:
        def change(d: dict) -> None:
            d["patient"] = bool(on)
        self.update(chat, change)

    # --- MCP servers ---
    def mcp_common(self, server: Any) -> str:
        """What all chats have. A choice made before the server was set up differently is void, and then the user is asked:
        they may have turned the old one off."""
        modes = self._get_config("mcp_modes", None)
        if modes is None or isinstance(modes, dict) and server.name not in modes:
            return "on" if server.ours else "approve"
        saved = modes.get(server.name) if isinstance(modes, dict) else None
        mode = saved.get("mode") if isinstance(saved, dict) and saved.get("id") == server.id else None
        mode = {True: "on", False: "off"}.get(mode, mode)  # YAML reads bare on/off as booleans
        return mode if mode in SWITCH else "approve"

    def mcp_safe(self, server: Any) -> bool:
        """The user said this server brings no text of strangers. For all chats, and until the server is set up differently.
        Of a server whose program or address is unknown nobody could tell that it became another one."""
        if not server.known:
            return False
        safe = self._get_config("safe_mcp", None)
        saved = safe.get(server.name) if isinstance(safe, dict) else None
        return isinstance(saved, dict) and saved.get("safe") is True and saved.get("id") == server.id

    def mcp(self, chat: str, server: Any) -> str:
        data = self.get(chat)
        saved, common = data["mcp"].get(server.name), self.mcp_common(server)
        if saved and saved["id"] == server.id and saved["mode"] in SWITCH:
            return saved["mode"]
        if self.strict(chat):  # mostly nobody is there to answer: only what the user called safe, and only before web content
            return "on" if common == "on" and self.mcp_safe(server) and (not data["taint"] or self.quiet(chat, "quiet_mcp")) else "off"
        return "approve" if saved and saved["mode"] and common == "on" else common  # chosen for another program of that name

    def mcp_asks(self, chat: str, server: Any) -> bool:
        """Hidden instructions could send something out through a server, or change what it holds, a safe one too."""
        data, mode = self.get(chat), self.mcp(chat, server)
        return mode == "approve" or mode == "on" and bool(data["taint"]) and not self.quiet(chat, "quiet_mcp")

    def mcp_seq(self, chat: str, server: Any) -> int:
        """Part of the key of an answer given in Hermes' window: moving the server's switch takes that answer back."""
        data = self.get(chat)
        saved = data["mcp"].get(server.name)
        return saved["seq"] if saved and saved["id"] == server.id else data["mcp_base"]

    def set_mcp(self, chat: str, server: Any, value: str) -> None:
        if value not in (*SWITCH, "default"):
            raise PolicyError(f"an MCP server can be {', '.join(SWITCH)} or default")

        def change(d: dict) -> None:
            d["mcp_seq"] += 1
            d["mcp"][server.name] = {"id": server.id, "mode": None if value == "default" else value, "seq": d["mcp_seq"]}
        self.update(chat, change)

    # --- network ---
    def set_net_mode(self, chat: str, mode: str, common: str) -> None:
        """common: the mode of chats without one of their own. Web search follows the network: a change of mode takes back a
        plain "on" chosen before it. What is stricter outlives it: "approve" always, "off" until every site is opened."""
        if mode not in (*NET_MODES, "default"):
            raise PolicyError(f"the network mode must be one of {', '.join(NET_MODES)} or default")

        def change(d: dict) -> None:
            before, after = d["net_mode"] or common, common if mode == "default" else mode
            d["net_mode"] = None if mode == "default" else mode
            if after != before:
                if d["search"] == "on" or after == "all" and d["search"] == "off":
                    d["search"] = None
                d["search_in"] = after if d["search"] == "off" else None  # "off" still ends when all chats open every site
        self.update(chat, change)

    def set_net_host(self, chat: str, verb: str, host: str, until: float | None = None) -> bool:
        """allow, deny or rm a site; returns whether the chat had it listed."""
        if verb not in ("allow", "deny", "rm"):
            raise PolicyError("a site can be allowed, denied or removed")
        host = clean_host(host)
        if verb != "rm":
            check_host(host, verb)

        def change(d: dict) -> bool:
            had = host in d["allow"] or host in d["deny"]
            d["allow"], d["deny"] = ([h for h in d[k] if h != host] for k in ("allow", "deny"))
            d["until"].pop(host, None)
            if verb != "rm":
                d[verb].append(host)
                if until:
                    d["until"][host] = until
            return had
        return self.update(chat, change)

    def set_serve(self, chat: str, verb: str, port: int, until: float | None = None) -> bool:
        """add or rm a port where the chat may run a server; returns whether the chat had it."""
        if verb not in ("add", "rm"):
            raise PolicyError("a server port can be added or removed")
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            raise PolicyError("a server port is a number from 1024 to 65535")

        def change(d: dict) -> bool:
            had = port in d["serve"]
            d["serve"] = [p for p in d["serve"] if p != port]
            d["serve_until"].pop(str(port), None)
            if verb == "add":
                d["serve"].append(port)
                if until:
                    d["serve_until"][str(port)] = until
            return had
        return self.update(chat, change)

    # --- web content ---
    def set_trusted_site(self, chat: str, verb: str, host: str) -> None:
        """add or rm a site whose text does not mark the chat."""
        if verb not in ("add", "rm"):
            raise PolicyError("a trusted site can be added or removed")
        host = clean_host(host)
        if verb == "add":
            check_trusted(host)

        def change(d: dict) -> None:
            d["trusted_sites"] = [h for h in d["trusted_sites"] if h != host] + ([host] if verb == "add" else [])
        self.update(chat, change)

    def trusted_site(self, chat: str, host: str) -> bool:
        off = self.sites_off(chat, "trusted")
        return any(site_matches(host, p) for p in [*(p for p in self.common_trusted() if clean_host(p) not in off), *self.get(chat)["trusted_sites"]] if isinstance(p, str))

    def common_trusted(self) -> list[str]:
        common = self._get_config("trusted_sites", None)
        return [p for p in common if isinstance(p, str)] if isinstance(common, list) else []

    def sites_off(self, chat: str, kind: str) -> set[str]:
        """Sites on a list of all chats (allow, deny or trusted) that this chat ignores."""
        return {s.partition(":")[2] for s in self.get(chat)["sites_off"] if s.startswith(f"{kind}:")}

    def set_site_off(self, chat: str, kind: str, host: str, off: bool) -> None:
        site = f"{kind}:{host}"
        if off != (site in self.get(chat)["sites_off"]):
            self.update(chat, lambda d: d.__setitem__("sites_off", sorted({*d["sites_off"], site} if off else {*d["sites_off"]} - {site})))

    def _tools(self, key: str) -> list:
        """The plugin's own list with what the settings add to it. The settings cannot take anything away."""
        value = self._get_config(key, None)
        added = [v.strip() for v in value if isinstance(v, str) and v.strip()] if isinstance(value, list) else []
        return list(dict.fromkeys([*self._defaults[key], *added]))

    def guarded_names(self) -> tuple[str, ...]:
        names = tuple(self._tools("guarded_names"))
        for name in names:
            if not _GUARD_NAME.fullmatch(name):
                raise PolicyError(f"guarded_names: {name!r} is not a name inside a folder (Latin letters, digits and . _ -), such as .envrc or .github/workflows")
        return names

    def is_new_tool(self, tool: str) -> bool:
        return unknown(tool, self._tools("web_tools"), self._tools("known_tools"))

    def is_web_tool(self, tool: str, args: dict) -> bool:
        if not listed(tool, self._tools("web_tools")):
            return False
        if tool == "desktop_preview":
            return False  # opening a page shows it to the user; reading brings its text to the model, marked by web.preview_gate
        return tool not in ("vision_analyze", "video_analyze") or any(isinstance(v, str) and v.lower().startswith(("http://", "https://")) for v in args.values())

    def taint(self, chat: str, tool: str) -> None:
        if chat:
            audit.record("marked", chat, by=tool)

        def change(d: dict) -> None:
            d["taint"] = {"tool": tool, "at": int(time.time())}
            d["taint_seq"] += 1  # a session-wide approval given earlier does not cover what was read since
        if chat:
            self.update(chat, change)
            if card := own_card():  # what Hermes itself writes down of this run, such as why it stopped, may carry the text too
                self.mark_card(card)

    def mark_card(self, card: str) -> None:
        """A kanban card now holds words of a chat that read web content: whoever reads the card gets the mark. Kept under a key
        of its own, because every worker is another process."""
        if not self.card_marked(card):
            self._state.set(self._key("card", card), True)

    def card_marked(self, card: str) -> bool:
        return self._state.get(self._key("card", card)) is True

    def trust(self, chat: str) -> None:
        audit.record("unmarked", chat)
        self.update(chat, lambda d: d.__setitem__("taint", None))

    # --- grants ---
    def attach(self, chat: str, raw: str, mode: str, hidden_roots: tuple[Path, ...], until: float | None = None, project: Path | None = None,
               exact: bool = False) -> dict:
        """project: the chat's project folder. It is open anyway, so a lasting rule for it is only a choice of mode.
        exact: *raw* is a real path checked a moment ago; refuse it if it leads elsewhere by now."""
        if mode not in ("ro", "rw"):
            raise PolicyError("mode must be ro or rw")
        path = check_path("attach", raw, hidden_roots)
        if exact and str(path) != raw:
            raise PolicyError(f"{raw} leads to {path} now")
        if not path.exists():
            raise PolicyError(f"{path} does not exist")
        if mode == "rw":
            check_writable(path)

        def change(d: dict) -> dict:
            before = next((f for f in d["files"] if f["path"] == str(path)), {})
            d["files"] = [f for f in d["files"] if f["path"] != str(path)]
            if path == project and not until:
                d["project"] = self._project(chat, mode)
                return {"id": None, "path": str(path), "mode": mode}
            after = before.get("after") if before.get("until") else before.get("mode")
            grant = {"id": d["next_id"], "path": str(path), "mode": mode, "at": int(time.time())} | ({"until": until} if until else {}) | (
                {"after": after} if until and after else {})
            d["next_id"] += 1
            d["files"].append(grant)
            return grant
        return self.update(chat, change)

    def revoke(self, chat: str, ident: int) -> dict | None:
        def change(d: dict) -> dict | None:
            gone = next((f for f in d["files"] if f["id"] == ident), None)
            d["files"] = [f for f in d["files"] if f["id"] != ident]
            return gone
        return self.update(chat, change)

    def set_project_mode(self, chat: str, mode: str) -> None:
        if mode not in ("ro", "rw"):
            raise PolicyError("mode must be ro or rw")
        self.update(chat, lambda d: d.__setitem__("project", self._project(chat, mode)))

    def _project(self, chat: str, mode: str) -> str | None:
        """None is the usual: writable. A strict chat's usual is read-only, so it keeps "rw" written down."""
        return "ro" if mode == "ro" else ("rw" if self.strict(chat) else None)

    def set_off(self, chat: str, path: str, off: bool) -> None:
        """Whether a rule made for all chats is ignored in this one."""
        if off or path in self.get(chat)["off"]:
            self.update(chat, lambda d: d.__setitem__("off", sorted({*d["off"], path} if off else {*d["off"]} - {path})))

    def drop(self, chat: str, path: str) -> None:
        """Nothing of this chat's own for *path*: what all chats have applies."""
        self.update(chat, lambda d: d.update(files=[f for f in d["files"] if f["path"] != path], off=[p for p in d["off"] if p != path]))

    def effective(self, chat: str, base: Policy) -> Policy:
        data = self.get(chat)
        if self.strict(chat):  # no folders from the settings; its sites list still counts
            base = replace(base, read=(), write=())
        off = set(data["off"])
        # The chat's own choice for a folder replaces the common one, so "only read" here holds even if all chats may write.
        own = {f["path"] for f in data["files"]}
        read, write = ([p for p in paths if str(p) not in own | off] for paths in (base.read, base.write))
        for f in data["files"]:
            path = Path(f["path"])
            if usable(path):
                (write if f["mode"] == "rw" else read).append(path)
        mode = data["net_mode"] if data["net_mode"] in NET_MODES else base.net["mode"]
        shared = {k: [h for h in base.net[k] if f"{k}:{h}" not in data["sites_off"]] for k in ("allow", "deny")}
        net = {"mode": mode, **{k: list(dict.fromkeys([*shared[k], *data[k]])) for k in ("allow", "deny")}}
        return replace(base, read=tuple(dict.fromkeys(read)), write=tuple(dict.fromkeys(write)), net=net, own=frozenset(map(Path, own)),
                       project_ro=data["project"] == "ro", mac=frozenset(k for k in MAC if self.mac(chat, k) == "on"),
                       hidden=(*base.hidden, *(p for p in SYSTEM if str(p) in off)),
                       guard=self.guarded_names() if data["taint"] else (), serve=tuple(data["serve"]))


def usable(path: Path) -> bool:
    """A granted path that is gone, or leads elsewhere now, is left out instead of following it."""
    try:
        return path.exists() and real(path) == path
    except OSError:
        return False
