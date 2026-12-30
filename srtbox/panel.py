"""What the desktop panel calls: plugin.srtbox.<name> over the gateway. Hermes has already checked that the caller may
control the session it names; everything else in the params is validated here."""
from __future__ import annotations

import collections
import hashlib
import logging
import subprocess
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import audit, lang, live, picker
from .asking import TEMPORARY, looks_secret
from .chats import DRAFT, Chats, usable
from .policy import LOGS, MACOS, SYSTEM, PolicyError, check_host, clean_host, linked, real

logger = logging.getLogger(__name__)
_KEEP = 30
_ROW = 500  # characters of a row the pane reads every time


class Denials:
    """The last refusals of each chat, for the panel; with keep=, its histories. In memory only: they say what a
    command tried, not what is allowed."""

    def __init__(self, changed: Callable[[str], None], keep: Callable[[], int] = lambda: _KEEP, event: str = "", size: int = _ROW):
        """keep: how many rows a chat has, asked each time, as it is a setting. event: the name of these rows in the audit file; empty for none. size: how much of a row's text is kept."""
        self._changed, self._lock, self._keep, self._event, self._size = changed, threading.Lock(), keep, event, size
        self._chats: dict[str, collections.OrderedDict[tuple, dict]] = {}
        self._told: dict[str, float] = {}
        self._over: set[str] = set()  # chats whose older rows were dropped since the list was last cleared

    def add(self, chat: str, kind: str, target: str, reason: str = "", more: dict | None = None) -> None:
        """more: what else the row shows, such as the links a search found; the latest call's replaces the earlier one's."""
        if not chat or not target:
            return
        if self._event:
            audit.record(self._event, chat, kind=kind, target=target[:max(2000, self._size)], reason=reason or None, more=more)
        now, target, keep = time.time(), target[:self._size], self._keep()
        with self._lock:
            rows = self._chats.setdefault(chat, collections.OrderedDict())
            row = rows.pop((kind, target), {"kind": kind, "target": target, "count": 0})
            row.update(count=row["count"] + 1, at=int(now), reason=reason[:300], **({} if more is None else {"more": more}))
            rows[(kind, target)] = row
            self._trim(chat, keep)
            quiet = now - self._told.get(chat, 0) < 1  # a retry loop must not flood the windows; they also poll
            if not quiet:
                self._told[chat] = now
        if not quiet:
            self._changed(chat)

    def restore(self, chat: str, kind: str, target: str, reason: str, at: int, more: dict | None = None, keep: int | None = None) -> None:
        """A row read back from the audit file after a restart: neither written there again nor announced."""
        target, keep = target[:self._size], self._keep() if keep is None else keep
        with self._lock:
            rows = self._chats.setdefault(chat, collections.OrderedDict())
            row = rows.pop((kind, target), {"kind": kind, "target": target, "count": 0})
            row.update(count=row["count"] + 1, at=at, reason=reason[:300], **({} if more is None else {"more": more}))
            rows[(kind, target)] = row
            self._trim(chat, keep)

    def _trim(self, chat: str, keep: int) -> None:
        rows = self._chats.get(chat, {})
        while len(rows) > keep:
            rows.popitem(last=False)
            self._over.add(chat)

    def of(self, chat: str) -> list[dict]:
        keep = self._keep()
        with self._lock:
            self._trim(chat, keep)  # the setting may have become smaller
            return [dict(r) for r in reversed(self._chats.get(chat, {}).values())]

    def over(self, chat: str) -> bool:
        """Whether the chat had more rows than are kept."""
        return chat in self._over

    def forget(self, chat: str, kind: str = "", target: str = "") -> None:
        with self._lock:
            if target:
                self._chats.get(chat, {}).pop((kind, target[:self._size]), None)
            else:
                self._chats.pop(chat, None)
                self._over.discard(chat)


def _id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


class Panel:
    def __init__(self, provider: Any, servers: Any):
        self._p, self._servers = provider, servers
        self._chats: Chats = provider.chats

    def _chat(self, params: dict, session_id: str | None) -> str:
        chat = self._chats.resolve(session_id or "")
        if not chat and (draft := params.get("draft")):
            self._chats.open_draft(draft[:100] if isinstance(draft, str) else "")
            return DRAFT
        if not chat:
            raise PolicyError("the call names no chat")
        self._chats.inherit(chat)
        return chat

    def _project(self, chat: str, params: dict) -> Path | None:
        if (places := self._p.places(chat) if chat != DRAFT else None) is not None:
            return places[0]
        cwd = params.get("cwd")
        found = self._p.project_for(cwd if isinstance(cwd, str) else "")
        return Path(found) if found else None

    def _common_folders(self) -> dict[str, str]:
        base = self._p.settings()
        return {str(p): mode for mode, paths in (("ro", base.read), ("rw", base.write)) for p in paths}

    # --- reading ---
    def get(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        chat = self._chat(params, session_id)
        data = self._chats.get(chat)
        out: dict[str, Any] = {
            "active": self._p.active(), "taint": data["taint"], "denials": self._p.denials.of(chat),
            "language": lang.chosen(),
            "terminal": {"value": self._chats.terminal(chat), "own": data["terminal"] is not None},
            "host": {"value": self._chats.host(chat), "own": data["host"] is not None},
        }
        try:
            out["mcp"] = [{"name": s.name, "id": s.id, "where": s.where, "live": live, "value": self._chats.mcp(chat, s), "common": self._chats.mcp_common(s), "safe": self._chats.mcp_safe(s), "known": s.known}
                          for s, live in self._servers.all(session_id or "")]
        except Exception as exc:  # Hermes' own list; the other rights do not depend on it
            logger.warning("srtbox: the MCP servers cannot be listed: %s", exc)
            out["mcp"] = []
        if chat == DRAFT:
            out["draft"] = {"set": self._chats.draft_is_set()}
        out["jobs"] = self._p.jobs(chat)
        out["home"] = str(Path.home())
        try:
            base = self._p.settings()
        except PolicyError as exc:
            return {**out, "error": str(exc)}
        policy = self._chats.effective(chat, base)
        env = self._p.find_env(chat)
        own, off, common = {f["path"] for f in data["files"]}, set(data["off"]), self._common_folders()
        if chat == DRAFT:
            cwd = params.get("cwd")
            out["draft"]["project"] = self._p.project_for(cwd if isinstance(cwd, str) else "")
        # What all chats share, whether or not this one replaces it with a choice of its own.
        out["sites_off"] = {k: sorted(self._chats.sites_off(chat, k)) for k in ("allow", "deny", "trusted")}
        out["common"] = {"mode": base.net["mode"], "allow": list(base.net["allow"]), "deny": list(base.net["deny"]),
                         "files": [{"path": p, "mode": mode, "usable": usable(Path(p)), "on": p not in off, "own": p in own, "links": self._p.links.of(p)} for p, mode in common.items()],
                         "system": [*({"path": str(p), "on": str(p) not in off} for p in SYSTEM), *({"path": str(p), "on": p in (*policy.read, *policy.write)} for p in LOGS)], "macos": [str(p) for p in MACOS]}
        out["search"] = {"value": self._chats.search(chat, policy.net["mode"]), "own": self._chats.own_search(chat, policy.net["mode"]) is not None}
        out["quiet"], out["quiet_mcp"] = self._chats.quiet(chat), self._chats.quiet(chat, "quiet_mcp")
        out["refuse_files"] = self._chats.refuses_files(chat)
        out["patient"], out["ask_seconds"] = bool(data.get("patient")), self._p.ask_seconds()
        out["instructions"] = data.get("instructions") or ""
        out["commands"] = [self._command_row(chat, c, {j.get("run") for j in out["jobs"]}) for c in self._p.commands.of(chat)]
        out["searches"] = self._p.searches.of(chat)
        out["opened"] = self._p.opened.of(chat)
        out["visits"] = [{**v, "trusted": self._chats.trusted_site(chat, v["target"])} for v in self._p.visits.of(chat)]
        out["limit"] = self._p.history_limit()
        out["over"] = {k: j.over(chat) for k, j in (("commands", self._p.commands), ("searches", self._p.searches), ("opened", self._p.opened), ("visits", self._p.visits))}
        out["trusted"] = {"own": list(data["trusted_sites"]), "common": [clean_host(h) for h in self._chats.common_trusted()]}
        out["project_mode"] = "ro" if data["project"] == "ro" else "rw"
        out["serve"] = [{"port": p, "until": data["serve_until"].get(str(p))} for p in data["serve"]]
        out["net"] = {"mode": policy.net["mode"], "own": data["net_mode"] is not None,
                      **{k: [{"host": h, "own": h in data[k], "until": data["until"].get(h)} for h in policy.net[k]] for k in ("allow", "deny")}}
        if env is not None:
            project = str(env.workspace) if env.workspace else None
        elif chat == DRAFT:
            project = out["draft"]["project"]
        else:
            ran, project = self._p.store.pinned(session_id or chat)
            if not ran:  # what the first command will get
                project = self._p.project_for(params["cwd"]) if isinstance(params.get("cwd"), str) else None
        known = env is not None or chat == DRAFT or ran or bool(params.get("cwd"))
        out["project"] = {"path": project, "links": self._p.links.of(project) if project else None} if known and chat != DRAFT else None
        # Where a chat without a project works: a folder of its own, never shared with another chat.
        out["own_folder"] = str(env.start_dir) if env is not None and env.workspace is None else None
        out["siblings"] = self._p.project_siblings(chat, Path(project) if project else None)
        out["files"] = [{"until": f.get("until"), "id": f["id"], "path": f["path"], "mode": f["mode"], "usable": usable(Path(f["path"])), "common": common.get(f["path"]), "links": self._p.links.of(f["path"])} for f in data["files"]]
        return out

    def command(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """The whole text of a command in the chat's history: `get` sends only its beginning. None when it is no longer there."""
        chat = self._chat(params, session_id)
        return {"text": next((c["target"] for c in self._p.commands.of(chat) if _id(c["target"]) == params.get("id")), None)}

    def _command_row(self, chat: str, c: dict, running: set) -> dict:
        """A row of the command history. `output`: what it printed can still be shown. `ended`, for a background one: its exit
        code, or empty when it left none, since it was stopped from outside; missing while it runs and when nothing is known of it."""
        run = (c.get("more") or {}).get("run")
        row = {**c, "id": _id(c["target"]), "target": c["target"][:_ROW], "cut": len(c["target"]) > _ROW, "run": run, "output": self._p.has_output(chat, run)}
        row.pop("more", None)
        if c["reason"] == "background" and row["output"] and run not in running:
            row["ended"] = self._p.exit_code(chat, run) or ""
        return row

    def output(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """What a command of this chat has printed so far. *seen*: the mark of the last answer; with no change since, no text."""
        chat, run = self._chat(params, session_id), params.get("run")
        try:
            got = self._p.output(chat, run)
        except OSError as exc:
            raise PolicyError(f"the output cannot be read: {exc}") from None
        if got is None:
            return {"known": False}
        return {"known": True, "exit": self._p.exit_code(chat, run), "mark": got[1], **({} if got[1] == params.get("seen") else {"text": live.screen(got[0])})}

    def badges(self, params: dict, **_: Any) -> dict:
        """Sidebar marks for many chats at once: the state of switches only, no paths and no sites."""
        ids = params.get("ids")
        if not isinstance(ids, list) or not self._p.active():
            return {"badges": {}}
        try:
            mode = self._p.settings().net["mode"]
        except PolicyError:
            return {"badges": {}}
        out = {}
        for raw in [i for i in ids if isinstance(i, str) and 0 < len(i) <= 200][:300]:
            chat = self._chats.resolve(raw)
            data = self._chats.get(chat)
            out[raw] = {"terminal": self._chats.terminal(chat), "host": self._chats.host(chat), "net": data["net_mode"] or mode, "taint": bool(data["taint"]), "quiet": self._chats.quiet(chat)}
        return {"badges": out, "language": lang.chosen()}

    def check(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """What the user is attaching to a message: the folders (paths) and files that are closed to the chat and may be opened.
        Files open without a question, so one that looks like a key is left out, and one reached through a link: a command may have
        put the link there, and the user sees only its name. The window with the question is for those."""
        chat, paths, files = self._chat(params, session_id), params.get("paths") or [], params.get("files") or []
        if not isinstance(paths, list) or not isinstance(files, list) or not self._p.active():
            return {"closed": [], "files": []}
        policy = self._chats.effective(chat, self._p.settings())
        places = self._p.places(chat) or (self._project(chat, params), None)
        out = []
        for raw in [p for p in paths if isinstance(p, str) and p.startswith("/")][:20]:
            path = real(raw)
            if path.is_dir() and not policy.visible(path, *places) and self._p.asker._candidates(path, "ro"):
                out.append({"path": str(path), "raw": raw, "secret": looks_secret(path)})
        single = []
        for raw in [p for p in files if isinstance(p, str) and p.startswith("/")][:20]:
            path = real(raw)
            if (path.is_file() and not linked(raw, path) and not policy.visible(path, *places) and not looks_secret(path) and not self._denied(path)
                    and {"path": str(path), "folder": False} in self._p.asker._candidates(path, "ro")):
                single.append(str(path))
        return {"closed": out, "files": list(dict.fromkeys(single)), "home": str(Path.home()), "project": str(places[0]) if places[0] else None, "taint": bool(self._chats.get(chat)["taint"])}

    @staticmethod
    def _denied(path: Path) -> bool:
        """A file Hermes itself does not give to a model."""
        try:
            from agent.context_references import _ensure_reference_path_allowed
            _ensure_reference_path_allowed(path)
            return False
        except Exception:
            return True

    # --- changing ---
    def change(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """What the user did in the panel. Written down once it is done."""
        out = self._change(params, session_id=session_id)
        audit.record("panel", self._chat(params, session_id), **{k: v for k, v in params.items() if k not in ("chat", "cwd")})
        return out

    def reveal(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """Shows a path of the pane in Finder, on the computer the gateway runs on. Only one the pane shows for this chat: the
        pane asks, Hermes has checked who asks, and the path is checked here."""
        path = params.get("path") if isinstance(params.get("path"), str) else ""
        if not path or path not in self._shown_paths(self.get(params, session_id=session_id)):
            raise PolicyError("this path is not in the pane of this chat")
        if not os.path.lexists(path):
            raise PolicyError(f"{path} is gone")
        try:
            subprocess.run(["/usr/bin/open", "-R", path], check=True, timeout=10, capture_output=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise PolicyError(f"Finder did not open: {exc}") from None
        return {"ok": True}

    def pick(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        """The user chooses folders and files in a macOS window. The pane then opens each for reading, or first asks: beside keys,
        when the choice was a link (a command may have put it there), and when it is open for writing, which the new rule would end."""
        chat, found = self._chat(params, session_id), {}
        chosen = picker.pick()
        policy, places = self._chats.effective(chat, self._p.settings()), self._p.places(chat) or (self._project(chat, params), None)
        for name, target in chosen:
            path = real(target)
            one = {"path": str(path), "folder": path.is_dir(), "secret": looks_secret(path), "link": str(name) if linked(str(name), path) else None,
                   "writable": policy.writable(path, *places)}
            if one["link"] is None or str(path) not in found:  # chosen both itself and by a link: no question about the link
                found[str(path)] = one
        return {"chosen": list(found.values())}

    @staticmethod
    def _shown_paths(out: dict) -> set[str]:
        common = out.get("common") or {}
        found = {(out.get("project") or {}).get("path"), out.get("own_folder"),
                 *(f.get("path") for f in out.get("files") or []), *(f.get("path") for f in common.get("files") or []),
                 *(f.get("path") for f in common.get("system") or []),
                 *(o.get("target") for o in out.get("opened") or [] if o.get("kind") == "file")}
        for rows in ([out.get("project") or {}], out.get("files") or [], common.get("files") or []):
            for row in rows:
                found.update(((row or {}).get("links") or {}).get("examples") or [])
        return {p for p in found if isinstance(p, str) and p}

    def _change(self, params: dict, *, session_id: str | None = None, **_: Any) -> dict:
        chat, action = self._chat(params, session_id), params.get("action")
        if (action == "arm") != (chat == DRAFT) and action not in (
                "reset", "terminal", "host", "mcp", "common_mcp", "safe_mcp", "trusted_site", "site_here", "clear_visits", "clear_opened", "clear_commands", "clear_searches", "search", "patient", "quiet", "quiet_mcp", "refuse_files", "instructions", "net_mode", "net_host", "serve", "attach", "revoke", "promote", "demote", "project_mode", "common_here", "common_folder", "common_site", "common_net_mode"):
            raise PolicyError(f"{action!r} does not apply here")
        data = self._chats.get(chat)
        text = lambda key: params[key] if isinstance(params.get(key), str) else ""  # noqa: E731
        if action in ("terminal", "host", "search"):
            self._chats.set_switch(chat, action, text("value"))
        elif action in ("quiet", "quiet_mcp"):
            self._chats.set_quiet(chat, params.get("value") is True, action)
        elif action == "refuse_files":
            self._chats.set_refuse_files(chat, params.get("value") is True)
        elif action == "patient":
            self._chats.set_patient(chat, params.get("value") is True)
        elif action == "instructions":
            self._chats.set_instructions(chat, text("value"))
        elif action in ("mcp", "common_mcp", "safe_mcp"):
            # The id is what the user saw: a server set up anew meanwhile is not the one they meant.
            server = next((s for s, _ in self._servers.all(session_id or "") if (s.name, s.id) == (text("name"), text("id"))), None)
            if server is None:
                raise PolicyError("this MCP server is gone or was set up differently; look again")
            if action == "safe_mcp":
                self._p.set_safe_mcp(server, params.get("value") is True)
            elif action == "common_mcp":
                self._p.set_common_mcp(server, text("value"))
            else:
                self._chats.set_mcp(chat, server, text("value"))
        elif action == "trusted_site":
            # promote and demote write the new place first, so the site is never untrusted in between.
            verb, host = text("verb"), clean_host(text("host"))
            if verb == "promote":
                self._p.set_common_trusted(host, "add")
                self._chats.set_trusted_site(chat, "rm", host)
            elif verb == "demote":
                self._chats.set_trusted_site(chat, "add", host)
                self._p.set_common_trusted(host, "rm")
            elif params.get("scope") == "all":
                self._p.set_common_trusted(host, verb)
            else:
                self._chats.set_trusted_site(chat, verb, host)
            if verb != "add" or params.get("scope") == "all":  # a new choice for all chats holds here too
                self._chats.set_site_off(chat, "trusted", host, False)
        elif action == "site_here":
            kind, host, on = text("list"), clean_host(text("host")), params.get("on")
            shared = {**{k: self._p.settings().net[k] for k in ("allow", "deny")}, "trusted": [clean_host(h) for h in self._chats.common_trusted()]}
            if host not in shared.get(kind, ()) or not isinstance(on, bool):
                raise PolicyError("no such rule for all chats")
            self._chats.set_site_off(chat, kind, host, not on)
        elif action == "net_mode":
            self._chats.set_net_mode(chat, text("value"), self._p.settings().net["mode"])
        elif action == "net_host":
            self._chats.set_net_host(chat, text("verb"), clean_host(text("host")))
            self._p.denials.forget(chat, "net", clean_host(text("host")))
        elif action == "serve":
            port = params.get("port")
            if text("verb") == "add" and port in self._p.hermes_ports():
                raise PolicyError(f"Hermes itself uses port {port}: a chat's server is never allowed there")
            self._chats.set_serve(chat, text("verb"), port)
        elif action == "open_site":
            # The button beside a refused site. With the network off it opens that one site, never more.
            host = clean_host(text("host"))
            check_host(host, "allow")
            if self._chats.effective(chat, self._p.settings()).net["mode"] == "off":
                self._chats.set_net_mode(chat, "whitelist", self._p.settings().net["mode"])
            self._chats.set_net_host(chat, "allow", host)
            self._p.denials.forget(chat, "net", host)
        elif action == "attach":
            path = text("path")
            # Switching between reading and writing keeps the time limit the folder was opened with.
            before = next((f.get("until") for f in data["files"] if f["path"] == path), None) if params.get("keep") is True else None
            if params.get("temp") is True:
                before = time.time() + TEMPORARY
            self._p.give(chat, path, text("mode"), until=before, project=self._project(chat, params), exact=params.get("exact") is True)
            self._p.denials.forget(chat, "file", path)
        elif action == "revoke":
            ident = params.get("id")
            if isinstance(ident, bool) or not isinstance(ident, int) or self._chats.revoke(chat, ident) is None:
                raise PolicyError("no such grant")
        elif action == "trust":
            self._chats.trust(chat)
        elif action == "stop":
            ident = params.get("id")
            if ident is not None and (isinstance(ident, bool) or not isinstance(ident, int)):
                raise PolicyError("no such process")
            return {"stopped": self._p.stop_jobs(chat, ident)}
        elif action == "promote":
            # From this chat to all of them. The common right is written first, so the chat never loses access in between.
            if (host := clean_host(text("host"))):
                verb = next((v for v in ("allow", "deny") if host in data[v]), None)
                if verb is None:
                    raise PolicyError(f"{host} is not on this chat's lists")
                self._p.set_common_site(host, verb)
                self._chats.set_site_off(chat, verb, host, False)
                self._chats.set_net_host(chat, "rm", host)
            else:
                grant = next((f for f in data["files"] if f["id"] == params.get("id")), None)
                if grant is None:
                    raise PolicyError("no such grant")
                self._p.give(chat, grant["path"], grant["mode"], everyone=True, project=self._project(chat, params), exact=True)
        elif action == "demote":
            # And back: this chat keeps what it has now, the others lose it.
            if (host := clean_host(text("host"))):
                verb = next((v for v in ("allow", "deny") if host in self._p.settings().net[v]), None)
                if verb is None:
                    raise PolicyError(f"{host} is not on the lists of all chats")
                self._chats.set_net_host(chat, verb, host)
                self._p.set_common_site(host, "rm")
                self._chats.set_site_off(chat, verb, host, False)
            else:
                path = text("path")
                if (mode := self._common_folders().get(path)) is None:
                    raise PolicyError(f"{path} is not open to all chats")
                # A folder that is gone gets no new grant, but leaves the common list all the same.
                # The project folder needs none either: it is open by itself.
                if path not in {f["path"] for f in data["files"]} and usable(Path(path)) and Path(path) != self._project(chat, params):
                    self._p.give(chat, path, mode, exact=True)
                self._chats.set_off(chat, path, False)
                self._p.set_common_folder(path, "none")
        elif action == "project_mode":
            self._chats.set_project_mode(chat, text("mode"))
        elif action == "common_here":
            path, on = text("path"), params.get("on")
            shared = path in self._common_folders()
            if not (shared or path in map(str, (*SYSTEM, *LOGS))) or not isinstance(on, bool):
                raise PolicyError("no such rule for all chats")
            if shared or path not in map(str, LOGS):
                self._chats.set_off(chat, path, not on)
            if path in map(str, LOGS):  # closed as they are: the box is a grant like any other
                for grant in [f for f in data["files"] if f["path"] == path and not on]:
                    self._chats.revoke(chat, grant["id"])
                if on and not shared:
                    self._p.give(chat, path, "ro", exact=True)
        elif action == "common_folder":
            if params.get("keep") is True or text("mode") == "none":  # changes the rule itself, not what this chat made of it
                self._p.set_common_folder(text("path"), text("mode"))
            else:
                self._p.give(chat, text("path"), text("mode"), everyone=True, project=self._project(chat, params), exact=params.get("exact") is True)
            self._p.denials.forget(chat, "file", text("path"))
        elif action == "common_site":
            self._p.set_common_site(clean_host(text("host")), text("verb"))
            for kind in ("allow", "deny"):
                self._chats.set_site_off(chat, kind, clean_host(text("host")), False)
            self._p.denials.forget(chat, "net", clean_host(text("host")))
        elif action == "common_net_mode":
            self._p.set_common_net_mode(text("value"))
        elif action == "arm":
            self._chats.arm()
        elif action == "reset":
            self._chats.clear_draft() if chat == DRAFT else self._chats.reset(chat)
        elif action == "clear_visits":
            self._p.visits.forget(chat)
        elif action == "clear_opened":
            self._p.opened.forget(chat)
        elif action == "clear_commands":
            self._p.commands.forget(chat)
            self._p.forget_outputs(chat, {j.get("run") for j in self._p.jobs(chat)})
        elif action == "clear_searches":
            self._p.searches.forget(chat)
        elif action == "clear_denials":
            self._p.denials.forget(chat)
        else:
            raise PolicyError(f"unknown action {action!r}")
        return self.get(params, session_id=session_id)
