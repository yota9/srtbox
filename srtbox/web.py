"""The chat's network mode for the web tools Hermes runs itself. They never pass the sandbox's proxy, so the same rules as in
broker/src/netpolicy.mjs (judge) are applied here, before the call."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .catalog import SEARCH_TOOLS
from .chats import Chats
from .policy import Policy
from .ports import address, local_port, this_machine

logger = logging.getLogger(__name__)
# tool → the argument with the address it fetches. Local files pass through these too and are not addresses.
URL_TOOLS = {"web_extract": "urls", "vision_analyze": "image_url", "video_analyze": "video_url", "kanban_attach_url": "url"}
LINKS = 10  # of one search, kept for the panel


def _address(host: str) -> Any:
    """As the broker reads it: see ports.address."""
    return address(host)


def target(url: str) -> tuple[str, int] | None:
    """(host, port) of an http address, or None when it cannot be read in one way only."""
    url = url.strip()
    if "://" not in url:
        url = f"https://{url}"
    if re.search(r"[\s\\\x00-\x1f]", url):
        return None
    try:
        parts = urlsplit(url)
        host, port = (parts.hostname or "").rstrip(".").lower(), parts.port
        if parts.scheme.lower() not in ("http", "https") or not host:
            return None
        address = _address(host)
        return str(address) if address else host.encode("idna").decode("ascii"), port or (80 if parts.scheme.lower() == "http" else 443)
    except (ValueError, UnicodeError):
        return None


def _matches(host: str, port: int, pattern: str) -> bool:
    if (m := re.fullmatch(r"(\[[^\]]+\]|[^:]+):(\d+)", pattern)) is not None:
        if int(m[2]) != port:
            return False
        pattern = m[1]
    pattern = pattern.strip("[]")
    return host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern


def judge(policy: Policy, host: str, port: int) -> bool | str:
    """True, 'ask', or why not."""
    mode, found = policy.net["mode"], _address(host)
    if mode == "off":
        return "the network is off for this chat"
    if this_machine(host) or (found and found.is_multicast):
        return True if port in policy.ports() and (host == "localhost" or found and found.is_loopback) else "it points at this machine"
    if mode != "all" and any(_matches(host, port, d) for d in policy.net["deny"]):
        return "it is on the deny list"
    if any(_matches(host, port, a) for a in policy.net["allow"] if not local_port(a)):
        return True
    if mode == "whitelist":
        return "it is not on the allow list"
    return "ask" if mode == "manual" or (found and not found.is_global) else True


def _wanted(tool: str, args: dict) -> list[tuple[str, int, str]] | None:
    """What the call will reach, as (host, port, text for the user). None: an address nobody can read."""
    raw = args.get(URL_TOOLS[tool])
    if isinstance(raw, str) and tool == "web_extract":
        try:
            raw = json.loads(raw)  # some models send the list as text
        except ValueError:
            pass
    out = []
    for url in raw if isinstance(raw, list) else [raw]:
        if isinstance(url, dict):
            url = url.get("url")
        if not isinstance(url, str) or (tool != "web_extract" and not url.strip().lower().startswith(("http:", "https:"))):
            if tool == "web_extract":
                return None
            continue
        if (found := target(url)) is None:
            return None
        out.append((*found, url))
    return out


def _keep_pages(provider: Any, chat: str, result: str, started: float) -> str:
    """A long page comes back cut, with the path of the whole text in Hermes' cache, which the sandbox hides. Copy that file to
    the chat's own copies and point the answer there. Only the file Hermes names after the page's own address, written during
    this call: a page's text cannot send the chat to another file."""
    from hermes_constants import get_hermes_dir
    from tools.web_result_cache import _host_slug
    cache = Path(get_hermes_dir("cache/web", "web_cache"))
    try:
        data = json.loads(result)
    except ValueError:
        return result
    pages = [r for r in data.get("results", []) if isinstance(r, dict)] if isinstance(data, dict) else []
    changed = False
    for page in pages:
        url, content = page.get("url"), page.get("content")
        if not isinstance(url, str) or not isinstance(content, str):
            continue
        saved = cache / f"{_host_slug(url)}-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:10]}.md"
        try:
            fresh = saved.lstat().st_mtime >= started
        except OSError:
            continue
        if f"Full text saved to: {saved}" in content and fresh and (copy := provider.keep(chat, saved)) is not None:
            page["content"], changed = content.replace(str(saved), str(copy)), True
    return json.dumps(data, indent=2, ensure_ascii=False) if changed else result


def make_preview_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """desktop_preview read brings the page's text to the model, and the call does not say which page: its answer does. A page
    the chat serves itself on this computer brings nothing new and leaves no mark; any other page, or no answer, marks it."""
    from .catalog import listed
    from .ports import address, local_port, this_machine

    def preview_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        if tool_name != "desktop_preview" or not isinstance(args, dict) or args.get("action") != "read" or not active():
            return next_call(args)
        chat = chats.note(session_id or "", conversation_id or "")
        if not listed(tool_name, chats._tools("web_tools")):
            return next_call(args)  # not a tool that reads pages
        result, own = None, False
        try:
            result = next_call(args)
            data = json.loads(result) if isinstance(result, str) else None
            url = data.get("url") if isinstance(data, dict) else None
            found = target(url) if isinstance(url, str) and url.strip() else None
            port = local_port(f"{found[0]}:{found[1]}") if found else None
            own = port is not None and port in chats.effective(chat, provider.settings()).servers() and provider.serves(chat, port)
        finally:
            if not own:
                chats.taint(chat, tool_name)
        return result
    return preview_gate


def found(result: Any) -> dict:
    """What a search brought, for the panel's history: {"found": how many, "links": [{"title", "url"}]} or {"error": why}.
    web_search answers with data.web, x_search with citations. An answer in another form gives {}."""
    try:
        data = json.loads(result)
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("error") or data.get("success") is False:
        return {"error": str(data.get("error") or "")[:300]}
    inner = data.get("data")
    rows = inner.get("web") if isinstance(inner, dict) else data.get("citations")
    if not isinstance(rows, list):
        return {}
    links = [{"title": str(r.get("title") or "")[:150], "url": str(r["url"])[:500]} if isinstance(r, dict) else {"title": "", "url": r[:500]}
             for r in rows if isinstance(r, str) and r or isinstance(r, dict) and r.get("url")]
    return {"found": len(links), "links": links[:LINKS]}


def _only_error(result: Any) -> bool:
    """An error that carries nothing else. One with results beside it (a service that failed halfway) brought text in."""
    if "error" not in found(result):
        return False
    return not any(isinstance(v, (dict, list)) and v or k in ("answer", "content", "results") and v for k, v in json.loads(result).items() if k != "error")


def make_web_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """Wraps the web tools; like the file gate it may wait for the user, which a hook may not."""
    def web_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        if tool_name not in SEARCH_TOOLS and tool_name not in URL_TOOLS or not active():
            return next_call(args)
        chat = ""
        try:
            # The hook that learns whose subagent this is runs after this gate.
            chat = chats.note(session_id or "", conversation_id or "")
            why = closed(tool_name, args, session_id, chat)
        except Exception as exc:  # Hermes runs the call anyway when a middleware fails
            logger.exception("srtbox: could not check %s", tool_name)
            why = f"srtbox could not check this call, so it was not made: {exc}"
        if why is not None:
            return json.dumps({"error": f"[srtbox] {why}. Do not look for a way around."}, ensure_ascii=False)
        started = time.time() - 1
        result = next_call(args)
        if tool_name in SEARCH_TOOLS and chat:
            if not _only_error(result):  # refused or failed: it brought nothing in
                try:
                    chats.taint(chat, tool_name)
                except Exception:
                    logger.exception("srtbox: could not mark %s after a search", chat)
                    return json.dumps({"error": "[srtbox] could not mark this chat as having read web content, so the results are not shown"})
            try:
                query = args.get("query") if isinstance(args, dict) else None
                provider.searches.add(chat, "search", " ".join(query.split())[:500] if isinstance(query, str) else "", tool_name, found(result))
            except Exception:  # the answer itself is fine; only the history lacks it
                logger.exception("srtbox: a search of %s was not noted", chat)
        if tool_name == "web_extract" and chat and isinstance(result, str):
            try:
                result = redirected(args, session_id, chat, result)
            except Exception:
                logger.exception("srtbox: could not check where the pages of %s led", chat)
                return json.dumps({"error": "[srtbox] could not check where the pages led, so they are not shown"})
        if tool_name == "web_extract" and chat and isinstance(result, str) and "cache/web/" in result:
            try:
                result = _keep_pages(provider, chat, result, started)
            except Exception:  # the answer itself is fine; only the copy is missing
                logger.exception("srtbox: could not keep the pages of %s", chat)
        return result

    def redirected(args: Any, session_id: str, chat: str, result: str) -> str:
        """A page may end at another address than the one asked for (a redirect). Hermes keeps the home network out; the
        chat's own lists are checked here: a page from a site closed to the chat is replaced by a refusal."""
        data = json.loads(result)  # an answer that cannot be read is not shown: see the caller
        pages = data.get("results", []) if isinstance(data, dict) else None
        if not isinstance(pages, list) or not all(isinstance(r, dict) for r in pages):
            raise ValueError("web_extract answered in an unknown form")
        asked = {(h, p) for h, p, _ in (_wanted("web_extract", args) or [])}
        changed = False
        for page in pages:
            url = page.get("url")
            found = target(url) if isinstance(url, str) and url.strip() else None
            if found is None and (page.get("content") or page.get("raw_content")):
                page.update(content="", raw_content="", error="[srtbox] the page does not say which address it came from, so it is not shown")
                changed = True
            if found is None or found in asked:
                continue
            host, port = found
            answer = judge(chats.effective(chat, provider.settings()), host, port)
            site = provider.asker.site_name(host, port)
            if answer == "ask":
                answer = provider.asker.web(chat, [session_id, chat], host, port, url[:200])
            if answer is True:
                provider.visits.add(chat, "net", host, "web_extract")
                continue
            provider.denials.add(chat, "net", site)
            page.update(content="", raw_content="", error=(f"[srtbox] the page led to {site}, which is closed to this chat: {answer}. "
                                                           f"Only the user can open it, in the Permissions panel or with /sandbox net allow {site}"))
            changed = True
        return json.dumps(data, indent=2, ensure_ascii=False) if changed else result

    def closed(tool_name: str, args: Any, session_id: str, chat: str) -> str | None:
        """Why the call may not go out, or None."""
        if tool_name in SEARCH_TOOLS:
            # One service, whatever is asked: there are no sites to choose between, so this is a switch and not a list.
            return None if chats.search(chat, chats.effective(chat, provider.settings()).net["mode"]) != "off" else (
                "web search is off in this chat. Only the user can turn it on, in the Permissions panel or with /sandbox search on")
        wanted = _wanted(tool_name, args) if isinstance(args, dict) else None
        if wanted is None:
            return "this address cannot be read; give a plain http(s) URL"
        for host, port, text in dict(((h, p), (h, p, t)) for h, p, t in wanted).values():
            answer = judge(chats.effective(chat, provider.settings()), host, port)
            site = provider.asker.site_name(host, port)
            if answer == "ask":
                answer = provider.asker.web(chat, [session_id, chat], host, port, text[:200])
            if answer is not True:
                provider.denials.add(chat, "net", site)
                return (f"{site} is closed to this chat: {answer}. Only the user can open it, in the "
                        f"Permissions panel or with /sandbox net allow {site}")
        for host, port, _ in wanted:
            provider.visits.add(chat, "net", host, tool_name)
        return None
    return web_gate
