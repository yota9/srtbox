"""Which of Hermes' tools the plugin treats in a way of its own. This file is the one place that says so: the settings form
shows each list read-only (the built_in_* fields of plugin.yaml, kept equal to these by a test), and the settings can only add
to the lists a user has reason to extend (web_tools, known_tools, guarded_names), never take from them. Written for 1.0.3: a
tool that a later Hermes adds is in no list, and is treated with care until it is (see `unknown`)."""
from __future__ import annotations

import fnmatch
from typing import Any

SHELL_TOOLS = frozenset({"terminal", "execute_code"})
FILE_TOOLS = frozenset({"read_file", "write_file", "patch", "search_files"})
# These run code or act with the user's own rights, outside the terminal backend: browser_exec is plain Python on the
# host, computer_use drives the desktop (and so Terminal.app). Pages in the preview pane or a connected browser run
# their scripts and reach the network from there, so a page written by the model would get around the network mode.
HOST_TOOLS = frozenset({"browser_exec", "browser_cdp", "computer_use", "desktop_preview", "drive_preview"})
# These write on a kanban card that is there already. A worker may write on its own card without a question, or it could never
# finish; the card is marked instead (Chats.mark_card).
CARD_TOOLS = frozenset({"kanban_attach", "kanban_attach_url", "kanban_block", "kanban_complete", "kanban_heartbeat",
                        "kanban_request_changes", "kanban_request_review", "kanban_schedule"})
# These leave something behind that later runs without this chat's limits, or that every later chat reads (memory). The words
# of a kanban card and its comments are the task of another agent, in a chat without this one's mark.
LASTING_TOOLS = CARD_TOOLS | {"cronjob_manage", "kanban_comment", "kanban_create", "skill_manage", "manage_catalog", "manage_connections", "memory"}
# These bring in what this chat has no right to: other chats' conversations (and with them files only they could open), and
# the user's terminal pane.
BEYOND_TOOLS = frozenset({"session_search", "read_terminal"})
# One service whatever is asked: the "Web search" switch, not the site lists. The answer carries long excerpts of pages, which
# may hold instructions as well as the pages themselves, so it marks the chat.
SEARCH_TOOLS = frozenset({"web_search", "x_search"})
# Files that later chats in the project read as instructions, or that programs outside the sandbox run on their own (a
# commit runs .husky and pre-commit, CI runs workflows, direnv .envrc). A chat that read web content may not write them.
GUARDED_NAMES = ("AGENTS.md", "CLAUDE.md", "HERMES.md", ".hermes.md", ".cursorrules", ".hermes", ".agents", ".cursor",
                 ".husky", ".pre-commit-config.yaml", ".github/workflows", ".envrc")
# Tools that bring in text written by strangers: they mark the chat.
WEB_TOOLS = ("web_extract", "browser_*", "desktop_preview", "drive_preview", "vision_analyze", "video_analyze", "web_search", "x_search",
             "discord", "a2a_call", "a2a_orchestrate", "a2a_history")
# Tools of Hermes that are harmless: they neither mark the chat nor ask.
KNOWN_TOOLS = ("a2a_discover", "a2a_list", "annotate_preview", "clarify", "close_terminal", "delegate_task", "desktop_project",
               "discord_admin", "focus_pane", "gui_tour", "image_generate", "kanban_*", "process_manage", "react_to_message",
               "read_window_below", "set_theme", "setup_beat", "show_tip", "skill_view", "skills_list", "text_to_speech",
               "todo_list", "tool_call", "tool_describe", "tool_search", "video_generate", "xai_video_edit",
               "xai_video_extend")

# The read-only fields of the settings form: key → (label, what is listed, what the plugin does with it).
BUILT_IN = {
    "built_in_sandbox": ("Built in: run in the sandbox", ("terminal", "execute_code", *sorted(FILE_TOOLS)),
                         "The plugin runs these itself, with the chat's folders and network."),
    "built_in_outside": ("Built in: outside the sandbox", tuple(sorted(HOST_TOOLS)),
                         "They act with your rights. The Outside the sandbox switch in the pane decides."),
    "built_in_lasting": ("Built in: ask after web content", tuple(sorted(LASTING_TOOLS)),
                         "They leave something later chats or jobs use. Once the chat has read web content, they need confirmation."),
    "built_in_beyond": ("Built in: always ask", (*sorted(BEYOND_TOOLS), "desktop_project"),
                        "They reach beyond the chat's rights; closed in background tasks. Also asked: cronjob_manage and kanban_create "
                        "for a folder the chat may not write."),
    "built_in_search": ("Built in: web search", tuple(sorted(SEARCH_TOOLS)), "The Web search switch in the pane decides: On, Ask before each "
                        "search, Off. The results mark the chat as having read web content."),
    "built_in_web": ("Built in: bring in text of others", WEB_TOOLS,
                     "They mark the chat as having read web content. Those that fetch an address are checked against the chat's "
                     "network mode first. Add more above."),
    "built_in_known": ("Built in: harmless", KNOWN_TOOLS, "They neither mark the chat nor ask. Add more above."),
    "built_in_guarded": ("Built in: closed after web content", GUARDED_NAMES,
                         "Names closed for writing in every writable folder while the chat is marked. Add more above."),
}
BUILT_IN_VALUE = "built in"


def built_in_description(key: str) -> str:
    _, names, what = BUILT_IN[key]
    return f"{', '.join(names)}. {what}"


def tool_lists() -> dict[str, list]:
    """The lists the settings add to."""
    return {"web_tools": list(WEB_TOOLS), "known_tools": list(KNOWN_TOOLS), "guarded_names": list(GUARDED_NAMES)}


def listed(tool: str, names: Any) -> bool:
    return isinstance(names, (list, tuple)) and any(isinstance(n, str) and fnmatch.fnmatchcase(tool, n.strip()) for n in names)


def unknown(tool: str, *lists: Any) -> bool:
    """A tool that came with Hermes itself, after this plugin was written. Other plugins and MCP servers are the user's own
    choice and not judged here."""
    if tool in SHELL_TOOLS | HOST_TOOLS | LASTING_TOOLS | FILE_TOOLS | BEYOND_TOOLS or any(listed(tool, names) for names in lists) or tool.startswith("mcp_"):
        return False
    try:
        from tools.registry import registry
        entry = registry.get_entry(tool)
    except Exception:
        return True
    module = getattr(entry.handler, "__module__", None) or "" if entry is not None else "hermes_plugins."  # no such tool: Hermes says so
    return not module.startswith(("hermes_plugins.", "tools.mcp."))
