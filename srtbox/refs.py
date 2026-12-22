"""Hermes puts the contents of @file:, @folder:, @git:, @url:, @diff and @staged into a message, reading them itself, outside the
sandbox. It does so also in the messages it writes on its own: a background command ended, a subagent reported. Their text comes
from the agent, so a command that prints "@file:Documents/x" would get the file. Here such text loses its references: the @
becomes a fullwidth one (as Hermes does for text of strangers), which reads the same and opens nothing. What still gets through
is stopped before the model sees it (make_notice_hook)."""
from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)
_KINDS = ("file", "folder", "git", "url")
_CUT = re.compile(r"@(?=[\w-]*$)")  # the start of one may end a piece of output, and Hermes joins pieces
ATTACHED = "\n\n--- Attached Context ---\n\n"
# How the messages Hermes writes itself begin: agent/completion_notices/rendering.py and tui_gateway/session_notifications.py
_NOTICE = re.compile(r"\s*(?:\[(?:IMPORTANT: |Background process |ASYNC DELEGATION )|[✔⏸✖⏱🔄]️? (?:\[[^\]\n]*\] )?(?:@\S+ )?Kanban )")
_FOLDED = "\n\n[Internal notification, not user input]\n"  # notices that arrived meanwhile go after the user's own words
_BLOCK = re.compile(r"^(?:📄|📁|📎|🌐|🧾|📌) (.+?) \(", re.MULTILINE)


def _pattern() -> re.Pattern:
    try:
        from agent.context_references import get_context_reference_providers
        kinds = (*_KINDS, *get_context_reference_providers())
    except Exception:
        kinds = _KINDS
    # Whatever stands before the @: Hermes masks keys in the text later, and that may put a sign there instead of a letter.
    return re.compile(rf"@(?=(?:{'|'.join(map(re.escape, kinds))}):|(?:diff|staged)\b)")


def inert(value: Any) -> Any:
    """The same value, with no reference in any of its strings."""
    if isinstance(value, str):
        return _pattern().sub("＠", value) if "@" in value else value
    if isinstance(value, dict):
        return {k: inert(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(inert(v) for v in value)
    return value


def typed(message: str) -> str:
    """The user's own words of a message: without what Hermes attached to it, and nothing of a message Hermes wrote."""
    words = message.split(ATTACHED, 1)[0].split(_FOLDED, 1)[0]
    return "" if _NOTICE.match(words) else words


def make_output_hook():
    """transform_terminal_output: Hermes passes the output of background processes here without env_type, before it goes into a
    message. A command the agent waits for answers in the tool's result, where nothing is expanded, and stays as it is."""
    def transform_terminal_output(output: Any = "", env_type: str = "", **_: Any):
        if env_type or not isinstance(output, str) or "@" not in output:
            return None
        clean = _CUT.sub("＠", inert(output))
        return clean if clean != output else None
    return transform_terminal_output


def make_subagent_hooks():
    """(subagent_start, transform_llm_output): a subagent's report comes to the chat as a message."""
    children, lock = OrderedDict(), threading.Lock()

    def subagent_start(child_session_id: Any = None, **_: Any) -> None:
        if isinstance(child_session_id, str) and child_session_id:
            with lock:
                children[child_session_id] = None
                while len(children) > 1000:
                    children.popitem(last=False)

    def transform_llm_output(response_text: Any = "", session_id: str = "", **_: Any):
        if session_id not in children or not isinstance(response_text, str):
            return None
        clean = inert(response_text)
        return clean if clean != response_text else None
    return subagent_start, transform_llm_output


def make_refs_gate(active: Callable[[], bool]):
    """tool_execution: arguments that Hermes repeats in its own messages later."""
    def refs_gate(tool_name: str = "", args: Any = None, next_call: Any = None, **_: Any):
        if isinstance(args, dict) and active():
            if tool_name == "delegate_task" or tool_name.startswith("kanban_") or tool_name == "process_manage" and args.get("action") == "handoff":
                args = inert(args)
            elif tool_name == "terminal" and args.get("background") and inert(args) != args:
                # Changing a command would change what it does.
                return ('{"error": "[srtbox] a background command may not hold @file:, @folder:, @git:, @url:, @diff or @staged: Hermes '
                        'would open them outside the sandbox when it reports the end of the command. Put the command in a script file and run that."}')
        return next_call(args)
    return refs_gate


def _brought(message: str) -> bool:
    """Whether Hermes attached something that the user's own words do not name."""
    if ATTACHED not in message:
        return False
    text, blocks = message.split(ATTACHED, 1)
    if not _NOTICE.match(text) and _FOLDED not in text:
        return False
    words = typed(message)
    for label in _BLOCK.findall(blocks):
        if label.startswith("git ") and re.search(r"@(?:diff|staged)\b|@git:", words):
            continue
        name = Path(label.split(":", 1)[-1].strip("`\"'")).name
        if not name or not re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", words):
            return True
    return False


def make_notice_hook(active: Callable[[], bool]):
    """pre_llm_call: a message of Hermes' own that still brought a file ends here. Hermes keeps its text from the model."""
    def pre_llm_call(user_message: Any = "", **_: Any):
        if not isinstance(user_message, str) or not active() or not _brought(user_message):
            return None
        logger.warning("srtbox: an automatic message had opened a file outside the sandbox; it was not given to the model")
        from .lang import T
        return {"action": "block", "message": T(
            "[srtbox] Автоматическое сообщение Hermes (итог фоновой команды или субагента) содержало ссылку на файл, и Hermes прочитал его вне песочницы. Модель этого сообщения не получила. Если вместе с ним ушло ваше, отправьте его ещё раз.",
            "[srtbox] An automatic Hermes message (the end of a background command or a subagent's report) held a reference to a file, and Hermes read it outside the sandbox. The model did not get that message. If yours went with it, send it again.")}
    return pre_llm_call
