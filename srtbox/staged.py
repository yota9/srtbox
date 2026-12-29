"""Files Hermes hands a chat from its own folders, which the sandbox hides: what the user attached (a dropped file,
a long paste, an image), the full text of a long subagent report, what a tool made for the chat (a generated image, a screenshot, speech).
Hermes expects the agent to read them there. The chat gets copies of exactly those files in its own folder (ChatStore.pages_of),
and only of files it was given: an attachment named in the user's own message, a file written during the chat's own tool call.
Pages of web_extract are copied in web.py the same way. A skill the chat loaded gets its folder opened for reading instead:
its scripts expect to run from there."""
from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from .chats import Chats
from .policy import _inside, real
from .refs import typed

logger = logging.getLogger(__name__)
_FILE_REF = re.compile(r'@file:(?:"([^"]+)"|`([^`]+)`|(\S+))')
_PATH_REF = re.compile(r'@(file|folder):(?:"([^"]+)"|`([^`]+)`|(\S+))')
_LINES = re.compile(r":\d+(?:-\d+)?$")  # @file:a.py:10-20
_REPORT = re.compile(r"/[^\s\"'`]*/subagent-summary-[\w.-]+\.txt")


def _hermes_dir(new: str, old: str) -> Path:
    from hermes_constants import get_hermes_dir
    return real(get_hermes_dir(new, old))


def attachment_dirs() -> tuple[Path, ...]:
    """Where Desktop stages what the user attaches: dropped files and long pastes."""
    from hermes_constants import get_hermes_home
    home = real(get_hermes_home())
    return home / "attachments", home / "composer-pastes"


def staged_dirs() -> tuple[Path, ...]:
    return (*attachment_dirs(), _hermes_dir("cache/delegation", "delegation_cache"), _hermes_dir("cache/web", "web_cache"))


def cache_dirs() -> tuple[Path, ...]:
    """The folders Hermes publishes to sandboxed backends: tool output, downloads, desktop uploads."""
    return tuple(dict.fromkeys(place for _, place in _cache_spellings()))


def _cache_spellings() -> list[tuple[str, Path]]:
    """(as Hermes writes it in answers, the real folder): a home behind a link (/var → /private/var) is written unresolved."""
    from terminal_backends.credential_files import get_cache_directory_mounts
    found = []
    for entry in get_cache_directory_mounts():
        written = Path(entry["host_path"]).expanduser()
        leads = real(written)
        found += [(str(written), leads), (str(leads), leads)]
    return list(dict.fromkeys(found))


def skill_roots() -> tuple[Path, ...]:
    from agent.skill_utils import get_all_skills_dirs
    return tuple(dict.fromkeys(real(d.expanduser()) for d in get_all_skills_dirs()))


def is_skill_folder(folder: Path, roots: tuple[Path, ...]) -> bool:
    """A skill's own folder under one of Hermes' skill folders, as written or as it really is (a linked skill)."""
    return any(p != r and _inside(p, r) for p in (folder.absolute(), real(folder)) for r in roots)


def hermes_note(path: Path) -> str | None:
    """Why the agent cannot have a file of Hermes itself, when that is the reason."""
    from hermes_constants import get_hermes_home
    try:
        if any(_inside(path, r) and path != r for r in skill_roots()):
            return "a skill's folder opens for reading once this chat loads the skill with skill_view"
        if _inside(path, real(get_hermes_home())):
            return ("Hermes' own files (keys, settings, data) stay closed to commands and file tools. A skill that needs them "
                    "cannot run in the sandbox: tell the user instead of looking for another way")
    except Exception:
        return None
    return None


def copy_of(provider: Any, chat: str, path: Path) -> Path | None:
    """The chat's copy of a file Hermes gave it, when the agent names the original."""
    try:
        if not chat or not any(_inside(path, d) for d in (*staged_dirs(), *cache_dirs())):
            return None
    except Exception:
        return None
    copy = provider.store.copy_place(chat, path)
    return copy if copy.is_file() else None


def _attached(message: str) -> list[tuple[str, Path]]:
    """(as written, the file) for each @file: reference in the message that is a file Desktop staged."""
    dirs, home, found = attachment_dirs(), Path.home(), []
    for m in _FILE_REF.finditer(message):
        raw = (m[1] or m[2] or m[3] or "").rstrip(".,;:)]}")
        if not raw:
            continue
        written = Path(raw).expanduser()
        for candidate in ([written] if written.is_absolute() else [home / written]):
            try:
                path = real(candidate)
            except OSError:
                continue
            if any(_inside(path, d) and path != d for d in dirs) and path.is_file():
                found.append((raw, path))
                break
    return list(dict.fromkeys(found))


def _sent(message: str) -> list[Path]:
    """The images, recordings and documents that came with the message itself. Hermes keeps them by content, as
    native-inputs/<sha256>/<name>, and writes that path into the message (`@image:…`, `[Image attached at: …]`)."""
    try:
        from gateway.session_ingress_media import native_inputs_root
        root = Path(native_inputs_root())
    except Exception:  # another release of Hermes
        return []
    found = []
    for spelled in dict.fromkeys((str(root), str(real(root)))):
        for m in re.finditer(re.escape(spelled) + r"/([0-9a-f]{64})/", message):
            folder = real(root) / m[1]
            # A name may hold spaces and brackets, so its end is not looked for in the text: the folder knows the name.
            names = [f for f in (folder.iterdir() if folder.is_dir() and not folder.is_symlink() else ()) if message.startswith(f.name, m.end())]
            if names:
                found.append(max(names, key=lambda f: len(f.name)))
    return [p for p in dict.fromkeys(found) if p.is_file() and not p.is_symlink()]


def _keep_sent(provider: Any, chat: str, path: Path) -> tuple[Path, Path | None]:
    """(the name the model knows, the chat's copy). Hermes mostly shows the model a second, short name of the file, sometimes
    the full one: the copy is found by both."""
    copy, short = provider.keep(chat, path), None
    try:
        from gateway.session_ingress_media import short_media_path
        short = short_media_path(path)
        if copy is not None and short is not None:
            second = provider.store.copy_place(chat, Path(short))
            second.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            second.unlink(missing_ok=True)
            os.link(copy, second)
            copy = second
    except Exception:
        logger.debug("srtbox: no copy under the short name of %s", path, exc_info=True)
    return Path(short or path), copy


def make_attach_hook(chats: Chats, active: Callable[[], bool], provider: Any):
    """pre_llm_call: copy what the user attached to this message, and tell the agent where the copies are."""
    def pre_llm_call(session_id: str = "", user_message: Any = "", parent_session_id: str = "", **_: Any):
        # A subagent's task is written by the model, which may have read a page: only the user's own message counts.
        if parent_session_id or not session_id or not active():
            return None
        if isinstance(user_message, list):  # with the image itself: its text parts
            user_message = "\n".join(p["text"] for p in user_message if isinstance(p, dict) and isinstance(p.get("text"), str))
        if not isinstance(user_message, str) or ("@file:" not in user_message and "native-inputs" not in user_message):
            return None
        try:
            chat, lines = chats.resolve(session_id), []
            for path in _sent(typed(user_message)):
                name, copy = _keep_sent(provider, chat, path)
                lines.append(f"{name} → {copy}" if copy else f"{name}: too large to copy, ask the user to put it in a folder of the chat")
            for raw, path in _attached(typed(user_message)):  # not references inside an attached file
                copy = provider.keep(chat, path)
                lines.append(f"{raw} → {copy}" if copy else f"{raw}: too large to copy, ask the user to put it in a folder of the chat")
        except Exception:
            logger.exception("srtbox: could not copy the attachments of %s", session_id)
            return None
        if not lines:
            return None
        return {"context": "[srtbox] Commands and file tools run in a sandbox that hides Hermes' own folders. The files attached to "
                           "this message are copied for this chat; use these paths:\n" + "\n".join(f"- {line}" for line in lines)}
    return pre_llm_call


def make_refs_hook(chats: Chats, active: Callable[[], bool], provider: Any):
    """pre_llm_call, a chat without a project: Hermes reads @file: and @folder: paths from its own folder (the home folder),
    while the chat's tools start in a folder of the chat. Give the agent the full paths, or it looks in the wrong place."""
    def pre_llm_call(session_id: str = "", user_message: Any = "", parent_session_id: str = "", **_: Any):
        if parent_session_id or not session_id or not isinstance(user_message, str) or not active() or not (
                "@file:" in user_message or "@folder:" in user_message):
            return None
        try:
            places = provider.places(chats.resolve(session_id))
            if places is not None and places[0] is not None:
                return None  # a project: Hermes and the tools start in the same folder
            from agent.runtime_cwd import scoped_session_cwd
            base, uploads, lines = Path(scoped_session_cwd() or Path.home()).expanduser(), attachment_dirs(), []
            for m in _PATH_REF.finditer(typed(user_message)):
                raw = (m[2] or m[3] or m[4] or "").rstrip(".,;)]}")
                path_text = _LINES.sub("", raw) if m[1] == "file" else raw
                if not path_text or Path(path_text).expanduser().is_absolute() or path_text.startswith("~"):
                    continue
                path = real(base / path_text)
                if path.exists() and not any(_inside(path, d) for d in uploads):  # attachments: make_attach_hook
                    lines.append(f"{raw} → {path}")
        except Exception:
            logger.debug("srtbox: could not resolve the references of %s", session_id, exc_info=True)
            return None
        if not lines:
            return None
        return {"context": f"[srtbox] The paths in this message's @ references are relative to {base}, not to the folder this chat's "
                           "tools start in. Use the full paths:\n" + "\n".join(f"- {line}" for line in dict.fromkeys(lines))}
    return pre_llm_call


def make_report_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """delegate_task: a long subagent report comes back cut, with the whole text in Hermes' cache. Copy it and point there.
    Only a report written during this very call: text inside a report cannot send the chat to another file."""
    def report_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        if tool_name != "delegate_task" or not active():
            return next_call(args)
        started = time.time() - 1
        result = next_call(args)
        if not isinstance(result, str) or "subagent-summary-" not in result:
            return result
        try:
            chat, folder = chats.note(session_id or "", conversation_id or ""), _hermes_dir("cache/delegation", "delegation_cache")
            for written in dict.fromkeys(_REPORT.findall(result)):
                path = Path(written)
                if real(path.parent) != folder or path.is_symlink() or not path.is_file() or path.stat().st_mtime < started:
                    continue
                if (copy := provider.keep(chat, path)) is not None:
                    result = result.replace(written, str(copy))
        except Exception:  # the report itself is fine; only the copy is missing
            logger.exception("srtbox: could not copy a subagent report")
        return result
    return report_gate


# Hermes tools that make a file for the chat in its cache. Only these: the answer of a command run in the sandbox is its own
# text, and naming there another chat's fresh file (an attachment keeps the name the user gave it) would copy it here.
MAKERS = ("image_generate", "text_to_speech", "video_generate", "xai_video_edit", "xai_video_extend", "browser_*")


def _makes_files(tool: str) -> bool:
    return any(tool == m or (m.endswith("*") and tool.startswith(m[:-1])) for m in MAKERS)


def make_made_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """A file a Hermes tool made in its cache during this call (image_generate, a browser screenshot, text_to_speech) is copied
    for the chat, and the answer says where. The original path stays: Hermes delivers that one to the user. Never from the
    folders of attachments: those come only through the user's own message (make_attach_hook)."""
    def made_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        if not _makes_files(tool_name) or not active():
            return next_call(args)
        started = time.time() - 1
        result = next_call(args)
        if not isinstance(result, str) or "/" not in result:
            return result
        try:
            copies, chat = {}, None
            uploads = attachment_dirs()
            for spelled, folder in (c for c in _cache_spellings() if c[0] in result and not any(_inside(c[1], d) for d in uploads)):
                for written in dict.fromkeys(re.findall(re.escape(spelled) + r"/[^\s\"'`<>|\\]+", result)):
                    path = Path(written.rstrip(".,;:)]}"))
                    if (str(path) in copies or path.is_symlink() or not path.is_file() or not _inside(real(path), folder)
                            or path.stat().st_mtime < started):
                        continue
                    chat = chat or chats.note(session_id or "", conversation_id or "")
                    if (copy := provider.keep(chat, path)) is not None:
                        copies[str(path)] = str(copy)
            if copies:
                try:
                    data = json.loads(result)
                except ValueError:
                    data = None
                if isinstance(data, dict):
                    data["sandbox_copies"] = copies
                    return json.dumps(data, ensure_ascii=False)
                return result + "\n[srtbox] Copies for this chat's commands and file tools: " + "; ".join(f"{k} → {v}" for k, v in copies.items())
        except Exception:
            logger.exception("srtbox: could not copy what %s made", tool_name)
        return result
    return made_gate


def make_skill_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """skill_view: the skill's folder opens for reading to this chat, so that its scripts run in the sandbox. Only a folder
    under Hermes' own skill folders: the model can point skill_view at any folder holding a SKILL.md."""
    def skill_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        result = next_call(args)
        if tool_name != "skill_view" or not isinstance(result, str) or not active():
            return result
        try:
            data = json.loads(result)
            where = data.get("skill_dir") if isinstance(data, dict) and data.get("success") else None
            if isinstance(where, str) and where:
                folder = Path(where).expanduser()
                if is_skill_folder(folder, skill_roots()) and folder.is_dir():
                    provider.open_skill(chats.note(session_id or "", conversation_id or ""), folder)
        except Exception:
            logger.exception("srtbox: could not open the folder of a skill")
        return result
    return skill_gate


def make_no_project_hook(chats: Chats, active: Callable[[], bool], provider: Any):
    """pre_llm_call, first turn of a chat without a project: Hermes tells the model it works in the home folder, which the sandbox
    closes, so its first file lands nowhere (and Hermes reports a failed edit). Say where it does work."""
    def pre_llm_call(session_id: str = "", is_first_turn: bool = False, parent_session_id: str = "", **_: Any):
        if not is_first_turn or parent_session_id or not session_id or not active():
            return None
        try:
            places = provider.places(chats.resolve(session_id))
        except Exception:
            return None
        if places is None or places[0] is not None:
            return None
        return {"context": "[srtbox] This chat has no project folder. Commands and file tools run in a sandbox where the home folder "
                           "is closed; they work in a folder of this chat, the terminal's current folder. Make files there with "
                           "relative paths (for example site/index.html), not under ~."}
    return pre_llm_call


# The text has a name and a tag of its own: "the user's instructions" could also mean what they ask for in their messages.
_PINNED = ("[The user's Chat Instructions. Follow them in every answer. They replace all earlier <chat_instructions>. "
           "If the user's message asks otherwise, follow the message.]")
_UNPINNED = "[The user removed the Chat Instructions. Ignore all earlier <chat_instructions>.]"


def make_instructions_hook(chats: Chats):
    """pre_llm_call, every turn: what the user wrote for this chat in the pane. Hermes adds it to the user's message, not to the
    system prompt, so the model's cache stays. It also keeps it there: earlier messages carry the text they were sent with, so
    new text says that it replaces the old, and the first message after a removal says that nothing of it holds. Not for subagents: they have a task of their own. Whether the sandbox is on
    does not matter here."""
    def pre_llm_call(session_id: str = "", parent_session_id: str = "", **_: Any):
        if parent_session_id or not session_id:
            return None
        try:
            chat = chats.resolve(session_id)
            text = chats.get(chat).get("instructions")
            gone = not text and chats.instructions_removed(chat)
        except Exception:
            logger.warning("srtbox: the chat's instructions were not read", exc_info=True)
            return None
        if gone:
            return {"context": _UNPINNED}
        if not isinstance(text, str) or not text.strip():
            return None
        return {"context": f"{_PINNED}\n<chat_instructions>\n{text.strip()}\n</chat_instructions>"}
    return pre_llm_call


def _with_notes(result: Any, notes: list[str]) -> Any:
    if not isinstance(result, str):
        return result
    try:
        data = json.loads(result)
    except ValueError:
        data = None
    if isinstance(data, dict):
        data["sandbox_notes"] = notes
        return json.dumps(data, ensure_ascii=False)
    return "\n".join([result.rstrip(), *notes])


def make_notes_gate(chats: Chats, active: Callable[[], bool], provider: Any):
    """Notes about the chat's background servers (the user answered a question, a server was stopped) reach the agent with the
    next tool it calls, not only with a terminal command (which delivers them itself)."""
    def notes_gate(tool_name: str = "", args: Any = None, next_call: Any = None, session_id: str = "", conversation_id: str = "", **_: Any):
        result = next_call(args)
        if not active():  # a terminal command delivers them in its output; a background one does not
            return result
        try:
            chat = chats.resolve(session_id or conversation_id)
            notes = provider.told(chat) if chat else []
            return _with_notes(result, notes) if notes else result
        except Exception:
            logger.exception("srtbox: could not add the sandbox's notes to %s", tool_name)
            return result
    return notes_gate


def make_notes_hook(chats: Chats, active: Callable[[], bool], provider: Any):
    """pre_llm_call: notes that came after the agent's last tool, such as the user's answer about a port given while the agent
    was already writing its reply, go with the user's next message."""
    def pre_llm_call(session_id: str = "", parent_session_id: str = "", **_: Any):
        if parent_session_id or not session_id or not active():
            return None
        try:
            notes = provider.told(chats.resolve(session_id))
        except Exception:
            return None
        return {"context": "\n".join(notes)} if notes else None
    return pre_llm_call


__all__ = ["make_refs_hook", "make_notes_gate", "make_notes_hook", "make_no_project_hook", "make_attach_hook", "make_report_gate", "make_made_gate", "make_skill_gate", "copy_of", "hermes_note", "staged_dirs"]
