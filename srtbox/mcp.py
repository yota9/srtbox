"""Which MCP server a call goes to.

A server is shared by all chats, so a chat's rights cannot apply to it; a chat only decides whether the agent may call it.
A server the user set up in Hermes may be called unless they choose otherwise, for a chat or for all; one that comes with a
project is asked about, since its .mcp.json arrives with somebody's repository. Whether it runs in a sandbox of its own
(broker/bin/srt-mcp) is not told: a program in between hides that, and then we would say something false."""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .lang import T

logger = logging.getLogger(__name__)
PROJECT_TOOL = "project_mcp"  # the user's own plugin: connects the servers of a project's .mcp.json and calls them past our hook


def _configured() -> dict:
    from hermes_cli.config import load_config_readonly
    servers = (load_config_readonly() or {}).get("mcp_servers")
    try:
        from hermes_cli.plugins import get_plugin_manager
        brought = get_plugin_manager().get_portable_mcp_servers()  # by other plugins; the user's own entry of that name wins
    except Exception:
        brought = {}
    return {**brought, **(servers if isinstance(servers, dict) else {})}


def _of_project(folder: str | None) -> dict:
    """What project_mcp would read: .mcp.json at the git root of the chat's folder."""
    from agent.skill_utils import find_project_root
    root = find_project_root(Path(folder)) if folder else None
    try:
        servers = json.loads((root / ".mcp.json").read_text("utf-8")).get("mcpServers") if root else None
    except (OSError, ValueError, AttributeError):
        return {}
    return servers if isinstance(servers, dict) else {}


def _where(entry: Any) -> str:
    if not isinstance(entry, dict):
        return T("адрес неизвестен", "address unknown")
    if isinstance(entry.get("url"), str):
        text = entry["url"].split("?")[0].split("#")[0]
        head, at, rest = text.partition("@")
        text = f"{head.split('://')[0]}://…@{rest}" if at else text  # a password may stand there
    else:
        args = entry.get("args")
        text = " ".join(map(str, [entry.get("command"), *(args if isinstance(args, list) else [])]))
    from agent.redact import redact_sensitive_text
    text = redact_sensitive_text(text, force=True)
    return text if len(text) <= 300 else text[:300] + " …"


@dataclass(frozen=True)
class Server:
    name: str
    id: str  # changes with the server's settings, so that a choice made for one program does not cover another
    where: str
    known: bool = False  # its settings were found, so another program under its name would have another id
    ours: bool = False  # set up in Hermes by the user, and no project puts another one under that name


class Servers:
    def __init__(self, folder_of: Callable[[str], str | None]):
        self._folder_of = folder_of

    def _server(self, name: str, entries: Iterable[Any], ours: bool = False) -> Server:
        found: list[Any] = []
        for entry in entries:
            if entry is not None and entry not in found:
                found.append(entry)
        key = hashlib.sha256(json.dumps([name, found], sort_keys=True, default=str).encode()).hexdigest()[:16]
        return Server(name, key, T(" или ", " or ").join(map(_where, found)) or T("адрес неизвестен", "address unknown"), bool(found), ours)

    def _either(self, name: str, project: dict, configured: dict) -> Server:
        mine, theirs = configured.get(name), project.get(name)
        return self._server(name, [theirs, mine], mine is not None and theirs in (None, mine))

    def _project(self, session_id: str) -> dict:
        try:
            return {str(k).strip(): v for k, v in _of_project(self._folder_of(session_id)).items()} if session_id else {}
        except Exception as exc:  # then the window says less, but it still comes
            logger.debug("srtbox: no project servers for %s: %s", session_id, exc)
            return {}

    def called(self, tool: str, args: dict, session_id: str) -> list[Server]:
        """The servers this call reaches; none if it is not a call to an MCP server."""
        if tool == PROJECT_TOOL:
            project = self._project(session_id)
            name = str(args.get("server") or "").strip() if args.get("action") in ("tools", "call") else None
            return [self._server(k, [v]) for k, v in project.items() if name is None or k == name] or [self._server(name or ".mcp.json", [])]
        from tools.registry import registry
        toolset = getattr(registry.get_entry(tool), "toolset", None) or ""
        if not toolset.startswith("mcp-"):
            return []
        return [self.named(toolset[4:], session_id)]

    def tools(self) -> dict[str, list[str]]:
        """The tools of every connected server, by server."""
        from tools.registry import registry
        found: dict[str, list[str]] = {}
        for entry in registry.get_all_entries():
            if (entry.toolset or "").startswith("mcp-"):
                found.setdefault(entry.toolset[4:], []).append(entry.name)
        return {name: sorted(found[name]) for name in sorted(found)}

    def named(self, name: str, session_id: str) -> Server:
        return self._either(name, self._project(session_id), _configured())

    def all(self, session_id: str) -> list[tuple[Server, bool]]:
        """Every server a chat can meet, and whether it is connected now."""
        configured, project = _configured(), self._project(session_id)
        from tools.mcp.manager import get_mcp_status, get_registered_mcp_server_names
        status = {s["name"]: s["status"] for s in get_mcp_status()}
        live = {n for n, s in status.items() if s in ("connected", "lazy")} | set(get_registered_mcp_server_names())
        names = [n for n in configured if status.get(n) != "disabled"] + sorted(live - set(configured))
        return [(self._either(n, project, configured), n in live) for n in names]
