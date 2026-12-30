"""An MCP server that is off in a chat is not shown to the model there, so that it costs no context and is not tried.

What the model sees of the servers stands at the very beginning of a request, and the provider's cache holds only up to the
first difference. So a chat's list is settled with its first message and then stays, whatever the user switches: a server
turned off later stays in the list and its calls are refused (guard.py decides about calls, not this file), one turned on later
is announced once in a message. When Hermes shortens the history that message may go, so a server that is on by then joins the
list. That costs the cache of the tools and the system prompt, which outlives the shortening otherwise; for the few lines of a
server turned off meanwhile it is not worth it, so nothing ever leaves the list.

Hermes has no switch for this, so the server's lines are cut out of the finished request and out of tool_search's answers. If
Hermes words them differently one day, a server shows up again; its calls stay closed."""
from __future__ import annotations

import json
import logging
import re
import threading
from collections import OrderedDict
from typing import Any, Callable

from .chats import Chats
from .mcp import Servers

logger = logging.getLogger(__name__)
_CATALOG = "Deferred tool catalog ("  # how Hermes begins the list inside tool_search's description
_HEAD = re.compile(r"(.+) tools \((\d+)\):")
_SUMMARY = re.compile(r"(.+) \((\d+) tools\b.*\)")
_NAMED = 40  # tools named in an announcement; tool_search finds the rest


def _cut_catalog(text: str, hidden: dict[str, list[str]]) -> str:
    """The description of tool_search without the servers in *hidden* ({server: its tools})."""
    head, mark, catalog = text.partition(_CATALOG)
    if not mark:
        return text
    tools, gone, kept, group = {t for names in hidden.values() for t in names}, 0, [], None

    def close() -> None:
        nonlocal group
        if group is not None and group[1]:
            kept.extend([f"{group[0]} tools ({group[2]}):", *group[1]])
        group = None

    first, *lines = catalog.split("\n")
    for line in lines:
        if m := _HEAD.fullmatch(line):
            close()
            group = [m[1], [], int(m[2])]
            continue
        if (m := _SUMMARY.fullmatch(line)) and not line.startswith("- "):
            close()
            if m[1] in hidden:
                gone += int(m[2])
            else:
                kept.append(line)
            continue
        names = [line[2:].split(":", 1)[0]] if line.startswith("- ") else line.split(", ")
        left = [n for n in names if n not in tools]
        cut = len(names) - len(left)
        gone += cut
        if group is not None:
            group[2] -= cut
        if left:
            (group[1] if group is not None else kept).append(", ".join(left) if cut else line)
    close()
    if not gone:
        return text
    head = re.sub(r"^Search (\d+) additional tools", lambda m: f"Search {max(int(m[1]) - gone, 0)} additional tools", head)
    return "\n".join([head + mark + first, *kept])


def _cut_tools(tools: list, hidden: dict[str, list[str]], closed: set[str]) -> list:
    """The request's tools without those servers, in whatever shape the provider wants a tool."""
    out = []
    for tool in tools:
        key = next((k for k in ("function", "toolSpec") if isinstance(tool, dict) and isinstance(tool.get(k), dict)), None)
        spec = tool[key] if key else tool
        if not isinstance(spec, dict):
            out.append(tool)
            continue
        # With Hermes' tool search off they stand in the request themselves, and one that was turned on must stand there again.
        if spec.get("name") in closed:
            continue
        said = spec.get("description")
        if isinstance(said, str) and _CATALOG in said and (cut := _cut_catalog(said, hidden)) != said:
            spec = {**spec, "description": cut}
            tool = {**tool, key: spec} if key else spec
        out.append(tool)
    return out


def _cut_request(request: dict, hidden: dict[str, list[str]], closed: set[str]) -> dict:
    out = dict(request)
    if isinstance(out.get("tools"), list):
        out["tools"] = _cut_tools(out["tools"], hidden, closed)
    config = out.get("toolConfig")  # Bedrock
    if isinstance(config, dict) and isinstance(config.get("tools"), list):
        out["toolConfig"] = {**config, "tools": _cut_tools(config["tools"], hidden, closed)}
    return out


def _cut_answer(tool: str, answer: Any, hidden: dict[str, list[str]]) -> Any:
    """What tool_search or tool_describe answered, without those servers."""
    try:
        data = json.loads(answer)
    except (TypeError, ValueError):
        return answer
    if not isinstance(data, dict):
        return answer
    names = {t for tools in hidden.values() for t in tools}
    tools = data.get("tools")
    found = [n for n in tools if n in names] if isinstance(tools, dict) else []
    for name in found:
        del tools[name]
    if tool == "tool_describe":
        if not found:
            return answer
        data["not_found"] = [*(data.get("not_found") or []), *found]
        data.setdefault("hint", "Names in not_found are not currently available.")
        return json.dumps(data, ensure_ascii=False)
    if isinstance(data.get("total_available"), int):
        data["total_available"] = max(data["total_available"] - len(names), 0)
    for row in data.get("results") or []:
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("available_sources"), list):
            row["available_sources"] = [s for s in row["available_sources"] if not (isinstance(s, dict) and s.get("name") in hidden)]
        for key in ("matches", "loaded"):
            if isinstance(row.get(key), list):
                row[key] = [n for n in row[key] if n not in names]
        if isinstance(row.get("match"), dict):
            row["match"] = {n: v for n, v in row["match"].items() if n not in names}
        if not row.get("matches") and not row.get("loaded") and row.get("outcome") not in ("none", None) and not row.get("apps"):
            row["outcome"], row["hint"] = "none", "No match. Do not rephrase. Try another approach or tell the user."
    return json.dumps(data, ensure_ascii=False)


class Hidden:
    """A chat's record is {server: {"listed": it is in the list the model sees, "told": the model believes it may call it}}. None:
    a chat begun before this file existed; its list holds everything."""

    def __init__(self, chats: Chats, active: Callable[[], bool], servers: Servers):
        self._chats, self._active, self._servers = chats, active, servers
        self._children: OrderedDict[str, tuple[str, dict]] = OrderedDict()  # a subagent's session: its chat, and a list of its own
        self._lock = threading.Lock()

    def _settle(self, session_id: str) -> tuple[str, dict[str, dict], dict[str, list[str]], dict[str, str]] | None:
        """(chat, its record, every connected server's tools, their modes), the record brought up to date and saved."""
        tools = self._servers.tools()
        with self._lock:
            child = self._children.get(session_id)
        chat = child[0] if child else self._chats.resolve(session_id)
        record = child[1] if child else self._chats.get(chat)["mcp_list"]
        if not tools or not isinstance(record, dict):
            return None
        modes = {name: self._chats.mcp(chat, self._servers.named(name, chat)) for name in tools}
        fresh = dict(record)
        for name, mode in modes.items():
            if name not in fresh:
                fresh[name] = {"listed": mode != "off", "told": mode != "off"}
            elif mode == "off" and fresh[name]["told"]:  # its calls are refused now; if it comes back, the model must hear of it
                fresh[name] = {**fresh[name], "told": False}
        self._save(chat, session_id, record, fresh)
        return chat, fresh, tools, modes

    def _save(self, chat: str, session_id: str, old: Any, new: Any) -> None:
        if new == old:
            return
        with self._lock:
            if session_id in self._children:
                self._children[session_id] = (chat, new)
                return

        def change(d: dict) -> None:
            d["mcp_list"] = new
        self._chats.update(chat, change)

    def pre_llm_call(self, session_id: str = "", parent_session_id: str = "", is_first_turn: bool = False, **_: Any):
        if not session_id or not self._active():
            return None
        try:
            if parent_session_id and parent_session_id != session_id:
                with self._lock:
                    if session_id not in self._children:
                        above = self._children.get(parent_session_id)
                        self._children[session_id] = (above[0] if above else self._chats.resolve(parent_session_id), {})
                        while len(self._children) > 1000:
                            self._children.popitem(last=False)
                return None
            if is_first_turn and self._chats.get(chat := self._chats.resolve(session_id))["mcp_list"] is None:
                self._save(chat, session_id, None, {})
            if (settled := self._settle(session_id)) is None:
                return None
            chat, record, tools, modes = settled
            news = [n for n in tools if modes[n] != "off" and not record[n]["told"]]
            self._save(chat, session_id, record, {**record, **{n: {**record[n], "told": True} for n in news}})
        except Exception:
            logger.warning("srtbox: could not settle which MCP servers the model sees", exc_info=True)
            return None
        return {"context": "\n".join(self._announce(n, tools[n]) for n in news)} if news else None

    @staticmethod
    def _announce(name: str, tools: list[str]) -> str:
        more = f" and {len(tools) - _NAMED} more, see `tool_search`" if len(tools) > _NAMED else ""
        return (f"[The user turned on the MCP server {name} in this chat. Its tools: {', '.join(tools[:_NAMED])}{more}. "
                "If they are not in your tool list, load them with `tool_describe` and call them with `tool_call`.]")

    def post_compaction(self, session_id: str = "", old_session_id: str = "", **_: Any) -> None:
        with self._lock:
            if session_id in self._children or old_session_id in self._children:  # its history, not the chat's
                return
        try:
            chat = (self._chats.known(session_id) or self._chats.known(old_session_id) or old_session_id or session_id)
            record = self._chats.get(chat)["mcp_list"] if chat and self._active() else None
            if isinstance(record, dict):  # the ones not listed are looked at again, by their modes of now
                self._save(chat, session_id, record, {n: r for n, r in record.items() if r["listed"]})
        except Exception:
            logger.warning("srtbox: the list of MCP servers was not renewed after compaction", exc_info=True)

    def _hidden(self, session_id: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """(servers the list was settled without, those of them that are still off). The first stay out of the list even when
        they are on by now, since the model was told in a message."""
        if not session_id or not self._active() or (settled := self._settle(session_id)) is None:
            return {}, {}
        _, record, tools, modes = settled
        unlisted = {n: t for n, t in tools.items() if not record[n]["listed"]}
        return unlisted, {n: t for n, t in unlisted.items() if modes[n] == "off"}

    def llm_request(self, request: Any = None, session_id: str = "", **_: Any):
        try:
            hidden, off = self._hidden(session_id) if isinstance(request, dict) else ({}, {})
            if not hidden or (cut := _cut_request(request, hidden, {t for tools in off.values() for t in tools})) == request:
                return None
            return {"request": cut, "source": "srtbox", "reason": "MCP servers that are off in this chat"}
        except Exception:  # nothing is opened by it: the calls are refused all the same
            logger.warning("srtbox: could not hide MCP servers from the model", exc_info=True)
            return None

    def search_gate(self, tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        answer = next_call(args)
        if tool_name not in ("tool_search", "tool_describe"):
            return answer
        try:
            _, off = self._hidden(session_id or conversation_id)
            return _cut_answer(tool_name, answer, off) if off else answer
        except Exception:
            logger.warning("srtbox: could not hide MCP servers from %s", tool_name, exc_info=True)
            return answer
