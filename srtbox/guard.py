"""The pre_tool_call hook: what the sandbox itself cannot decide. An exception or timeout here blocks the call."""
from __future__ import annotations

import functools
import hashlib
import json
import os
import shlex
from pathlib import Path
from typing import Any, Callable

import logging

from . import audit
from .lang import T
from .catalog import BEYOND_TOOLS, FILE_TOOLS, HOST_TOOLS, LASTING_TOOLS, SHELL_TOOLS
from .chats import Chats, strict_chat
from .mcp import PROJECT_TOOL, Servers
from .staged import copy_of, hermes_note
from .policy import PolicyError

logger = logging.getLogger(__name__)

HOST_RU = {"browser_exec": "Управление браузером", "browser_cdp": "Управление браузером", "computer_use": "Управление мышью и клавиатурой",
           "desktop_preview": "Открытие страницы в окне Hermes", "drive_preview": "Действия на открытой странице"}
HOST_EN = {"browser_exec": "Browser control", "browser_cdp": "Browser control", "computer_use": "Mouse and keyboard control",
           "desktop_preview": "Opening a page in a Hermes window", "drive_preview": "Actions on an open page"}


def approvals_bypassed() -> bool:
    """True when Hermes would answer an approval itself (yolo, approvals.mode: off)."""
    try:
        from approval import context, gate
        return bool(gate._yolo_active()) or context._get_approval_mode() == "off"
    except Exception:
        return True


def _what(tool: str, args: dict) -> str:
    text = next((args[k] for k in ("command", "code") if isinstance(args.get(k), str)), None)
    if text is None:
        text = ", ".join(f"{k}={v}" for k, v in args.items() if isinstance(v, (str, int, bool)))
    return f"{tool}: {text if len(text) <= 600 else text[:600] + ' … (cut)'}"


def make_hook(chats: Chats, active: Callable[[], bool], writable: Callable[[str, Path], bool], servers: Servers):
    def block(message: str) -> dict:
        return {"action": "block", "message": f"[srtbox] {message}"}

    def ask(tool: str, args: dict, why: str, rule: str, way_out: str) -> dict:
        if approvals_bypassed():
            # Hermes would wave this through without a person, which is exactly what must not happen here.
            return block(f"{why}. Approvals are switched off in Hermes, so nobody can confirm this call. {way_out}")
        return {"action": "approve", "message": f"{why}. {_what(tool, args)}", "rule_key": f"srtbox:{rule}"}

    def pre_tool_call(tool_name: str = "", args: Any = None, session_id: str = "", conversation_id: str = "", **kw: Any):
        decision = decide(tool_name, args, session_id, conversation_id, **kw)
        if decision is not None:
            # Hermes' window gives the answer; whether the call then ran shows in the "ran" lines and Hermes' own log.
            audit.record("blocked" if decision["action"] == "block" else "asked", chats.resolve(session_id or ""), tool=tool_name,
                         call=_what(tool_name, args if isinstance(args, dict) else {})[:2000], why=decision["message"][:500])
        return decision

    def decide(tool_name: str = "", args: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        args = args if isinstance(args, dict) else {}
        chat = chats.note(session_id or "", conversation_id or "")
        if not active():
            return None
        tag = hashlib.sha256(chat.encode()).hexdigest()[:12]
        # One approval per distinct call: "for this session" must not cover whatever comes next.
        exact = f"{tag}:{tool_name}:{hashlib.sha256(repr(sorted(args.items(), key=str)).encode()).hexdigest()[:16]}"
        decision = None
        new = chats.is_new_tool(tool_name)
        if tool_name in SHELL_TOOLS:
            mode = chats.terminal(chat)
            if mode == "off":
                return block("The terminal is off in this chat. Only the user can turn it on: /sandbox terminal on.")
            if mode == "approve":
                decision = ask(tool_name, args, T("Терминал этого чата требует подтверждения", "This chat's terminal needs your confirmation"), exact, "The user can run /sandbox terminal on.")
        elif new or tool_name in HOST_TOOLS and not (tool_name == "desktop_preview" and args.get("action") in ("read", "close")):
            # "For this session" and "always" in Hermes' window mean this tool in this chat, until the switch is moved.
            # Answering for one exact call would be pointless: the next click or script is always a different one.
            whole = f"{tag}:{tool_name}:{chats.get(chat)['host_seq']}"
            mode = chats.host(chat)
            if mode == "off":
                return block(f"{tool_name} is off in this chat because it runs outside the sandbox. Only the user can allow it: /sandbox host on.")
            if mode == "approve":
                decision = ask(tool_name, args, T(
                    f"{HOST_RU.get(tool_name, 'Новый инструмент Hermes, которого srtbox ещё не знает; возможно, он работает')}{' —' if tool_name in HOST_RU else ''} вне песочницы, с вашими правами. Синяя кнопка разрешит один раз. Варианты из списка "
                    f"разрешат {tool_name} целиком, но только в этом чате: первый — до перезапуска Hermes, второй — насовсем",
                    f"{HOST_EN.get(tool_name, 'A new Hermes tool srtbox does not know yet; it may run')}{' runs' if tool_name in HOST_EN else ''} outside the sandbox, with your rights. The blue button allows it once. The options in the list "
                    f"allow {tool_name} as a whole, but only in this chat: the first until Hermes restarts, the second for good"), whole, "The user can run /sandbox host on.")
        elif tool_name.startswith("mcp_") or tool_name == PROJECT_TOOL:
            reached = servers.called(tool_name, args, session_id or chat)
            modes = {s.name: chats.mcp(chat, s) for s in reached}
            if shut := [n for n, mode in modes.items() if mode == "off"]:
                return block(f"The MCP server {', '.join(shut)} is off in this chat. Do not look for a way around; only the user can turn it on: /sandbox mcp {shlex.quote(shut[0])} on.")
            if asked := [s for s in reached if modes[s.name] == "approve"]:
                which = ", ".join(T(f"«{s.name}» ({s.where})", f"“{s.name}” ({s.where})") for s in asked)
                many = len(asked) > 1
                decision = ask(tool_name, args, T(
                    f"MCP-{'серверы' if many else 'сервер'} {which}. Сеть и папки чата на {'них' if many else 'него'} не действуют. Синяя кнопка разрешит один раз. Варианты из списка разрешат "
                    "сервер целиком, но только в этом чате: первый — до перезапуска Hermes, второй — насовсем",
                    f"MCP {'servers' if many else 'server'} {which}. The chat's network and folders do not apply to {'them' if many else 'it'}. The blue button allows it once. The options in the list allow "
                    "the server as a whole, but only in this chat: the first until Hermes restarts, the second for good"),
                               f"{tag}:mcp:" + ",".join(f"{s.id}:{chats.mcp_seq(chat, s)}" for s in asked), f"The user can run /sandbox mcp {shlex.quote(asked[0].name)} on.")
        elif tool_name in BEYOND_TOOLS:
            if strict_chat(chat):
                return block(f"{tool_name} is off for background tasks and chats from outside this computer: it reads beyond this chat's rights.")
            what = {"session_search": T("Поиск по другим чатам: в них может быть то, что этому чату не открыто", "Search in other chats: they may hold what this chat may not open"),
                    "read_terminal": T("Чтение вашей панели терминала: там могут быть ключи и вывод ваших команд", "Reading your terminal pane: it may show keys and the output of your commands")}[tool_name]
            decision = ask(tool_name, args, T(f"{what}. Синяя кнопка разрешит один раз, варианты из списка — {tool_name} в этом чате",
                                              f"{what}. The blue button allows it once, the options in the list allow {tool_name} in this chat"),
                           f"{tag}:{tool_name}", f"The user can allow {tool_name} in Hermes' window.")
        elif tool_name in ("cronjob_manage", "kanban_create") and (folder := _job_folder(args, chat, writable)):
            # The job becomes a chat of its own, with that folder as its project.
            decision = ask(tool_name, args, T(f"Агент хочет запустить задачу в {folder}, а эта папка не открыта этому чату для записи", f"The agent wants to start a job in {folder}, which is not open for writing in this chat"), exact, "The user can create the job.")
        elif tool_name == "desktop_project":
            # Moves the chat to another folder, and a chat may write to the folder it starts in.
            decision = ask(tool_name, args, T("Агент хочет сменить папку проекта этого чата", "The agent wants to change this chat's project folder"), exact, "The user can open the folder themselves.")
        if decision is None and tool_name in SHELL_TOOLS | LASTING_TOOLS:
            # Not the host tools: the user lets those in by the switch, and the browser itself brings web content each time.
            data = chats.get(chat)
            if data["taint"]:
                decision = ask(tool_name, args, T(f"Чат читал веб ({data['taint']['tool']}): там могли быть скрытые инструкции", f"This chat has read web content ({data['taint']['tool']}), which may carry hidden instructions"),
                               f"{tag}:web{data['taint_seq']}", "The user can run /sandbox trust.")
        if (new or chats.is_web_tool(tool_name, args)) and (decision is None or decision["action"] != "block"):
            # Marked before it runs: an after-the-fact hook may be skipped when it is slow.
            chats.taint(chat, tool_name)
        return decision

    return pre_tool_call


def _job_folder(args: dict, chat: str, writable: Callable[[str, Path], bool]) -> str | None:
    for key in ("workdir", "workspace_path"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip() and not writable(chat, Path(os.path.expanduser(raw.strip())).resolve()):
            return raw
    return None


def fail_closed(gate: Callable[..., Any]) -> Callable[..., Any]:
    """Hermes runs a tool anyway when a middleware raises before calling on (it skips the middleware). A gate of the sandbox that
    fails to decide must refuse instead; once the tool has run, its error is Hermes' to handle as usual."""
    @functools.wraps(gate)
    def guarded(**kw: Any) -> Any:
        ran, next_call = [False], kw.get("next_call")

        def on(*a: Any, **k: Any) -> Any:
            ran[0] = True
            return next_call(*a, **k)
        try:
            return gate(**{**kw, "next_call": on})
        except Exception as exc:
            if ran[0]:
                raise
            logger.exception("srtbox: %s could not decide about %s", gate.__name__, kw.get("tool_name"))
            return json.dumps({"error": f"[srtbox] the sandbox could not check this call ({exc}), so it was not run. "
                                        "Tell the user; retrying will not help until it is fixed."}, ensure_ascii=False)
    return guarded


def make_file_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """Wraps the file tools. The sandbox decides on its own; this asks the user first, and says what a refusal is, because
    the tools turn it into "not found" or "0 results". Not a hook: those end after 30 seconds, and people read slower."""
    def file_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "",
                  task_id: str = "", **_: Any):
        if tool_name not in FILE_TOOLS or not isinstance(args, dict) or not active():
            return next_call(args)
        raw, chat = args.get("path"), chats.note(session_id or "", conversation_id or "")  # a subagent may be new here
        if not isinstance(raw, str) or not raw.strip():
            return next_call(args)
        if not os.path.isabs(os.path.expanduser(raw.strip())):
            try:
                provider.seed_cwd(chat, task_id)
            except Exception:
                logger.exception("srtbox: could not record the chat's folder")
        mode = "rw" if tool_name in ("write_file", "patch") else "ro"
        path = provider.locate(chat, raw.strip())
        if path is not None and mode == "ro" and (copy := copy_of(provider, chat, path)) is not None:
            args, path = {**args, "path": str(copy)}, copy  # Hermes named its own folder, which the sandbox hides
        if path is not None and mode == "rw" and provider.guarded(chat, path):
            provider.denials.add(chat, "file", str(path), "write")
            return json.dumps({"error": f"[srtbox] {path} is protected while this chat is marked as having read web content: later chats or "
                                        "programs outside the sandbox take it as instructions. Do not look for a way around; "
                                        "the user can lift the mark with /sandbox trust"}, ensure_ascii=False)
        if path is None or not provider.closed(chat, path, mode):
            provider.opened.add(chat, "file", str(path or raw.strip()), tool_name)
            return next_call(args)
        if (advice := provider.temp_hint(path, mode, (provider.places(chat) or (None, None))[1])) is not None:
            return json.dumps({"error": f"[srtbox] {path} is closed in the sandbox; {advice}."}, ensure_ascii=False)
        if (why := hermes_note(path) or provider.home_hint(chat, path, mode)) is not None:
            provider.denials.add(chat, "file", str(path), "write" if mode == "rw" else "read")
            return json.dumps({"error": f"[srtbox] {path}: {why}."}, ensure_ascii=False)
        if provider.asker.files(chat, [session_id, chat], path, mode) is not None:
            provider.opened.add(chat, "file", str(path), tool_name)
            return next_call(args)
        provider.denials.add(chat, "file", str(path), "write" if mode == "rw" else "read")
        return json.dumps({"error": f"[srtbox] {path} is not open to this chat{' for writing' if mode == 'rw' else ''}. Do not look for a way around; "
                                    f"only the user can open it: /sandbox attach {path if path.is_dir() else path.parent} {mode}."
                                    + (provider.write_hint(chat, path) if mode == "rw" else "")}, ensure_ascii=False)
    return file_gate


__all__ = ["make_hook", "make_file_gate", "approvals_bypassed", "PolicyError"]
