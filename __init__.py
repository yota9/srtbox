"""srtbox: a Hermes terminal backend that runs commands under Anthropic's sandbox-runtime (srt)."""
from __future__ import annotations


def register(ctx) -> None:
    from .srtbox.catalog import tool_lists
    from .srtbox.command import SandboxCommand
    from .srtbox.guard import fail_closed, make_card_marks, make_file_gate, make_hook, make_mcp_marks
    from .srtbox.hidden import Hidden
    from .srtbox.mcp import Servers
    from .srtbox.panel import Panel
    from .srtbox.web import make_preview_gate, make_web_gate
    from .srtbox.refs import make_notice_hook, make_output_hook, make_refs_gate, make_subagent_hooks
    from .srtbox.staged import make_attach_hook, make_made_gate, make_no_project_hook, make_report_gate, make_skill_gate, make_notes_gate, make_notes_hook, make_refs_hook, make_instructions_hook
    from .srtbox.provider import SrtboxProvider

    provider = SrtboxProvider(get_config=ctx.get_config, state=ctx.state, set_config=ctx.set_config, request=getattr(ctx, "request_client", None),
                              defaults=tool_lists())
    servers = Servers(provider.folder_of)
    ctx.register_terminal_environment_provider(provider)
    ctx.register_hook("pre_tool_call", make_hook(provider.chats, provider.active, provider.may_write, servers))
    mcp_started, mcp_ended, mcp_gate = make_mcp_marks(provider.chats, provider.active, servers)
    ctx.register_hook("on_tool_start", mcp_started)
    ctx.register_hook("post_tool_call", mcp_ended)
    # First: it sees every answer, also one another gate gives without running the tool.
    ctx.register_middleware("tool_execution", fail_closed(make_notes_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_file_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_web_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(mcp_gate))
    card_gate, card_told = make_card_marks(provider.chats, provider.active)
    ctx.register_middleware("tool_execution", fail_closed(card_gate))
    ctx.register_hook("pre_llm_call", card_told)
    ctx.register_middleware("tool_execution", fail_closed(make_preview_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_report_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_made_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_skill_gate(provider.chats, provider.active, provider)))
    ctx.register_middleware("tool_execution", fail_closed(make_refs_gate(provider.active)))
    ctx.register_hook("transform_terminal_output", make_output_hook())
    for name, hook in zip(("subagent_start", "transform_llm_output"), make_subagent_hooks()):
        ctx.register_hook(name, hook)
    ctx.register_hook("pre_llm_call", make_notice_hook(provider.active))
    ctx.register_hook("pre_llm_call", make_attach_hook(provider.chats, provider.active, provider))
    ctx.register_hook("pre_llm_call", make_no_project_hook(provider.chats, provider.active, provider))
    ctx.register_hook("pre_llm_call", make_notes_hook(provider.chats, provider.active, provider))
    ctx.register_hook("pre_llm_call", make_refs_hook(provider.chats, provider.active, provider))
    ctx.register_hook("pre_llm_call", make_instructions_hook(provider.chats))
    hidden = Hidden(provider.chats, provider.active, servers)
    ctx.register_hook("pre_llm_call", hidden.pre_llm_call)
    ctx.register_hook("post_compaction", hidden.post_compaction)
    ctx.register_middleware("llm_request", hidden.llm_request)
    ctx.register_middleware("tool_execution", hidden.search_gate)
    ctx.register_hook("on_session_open", provider.chats.adopt)
    ctx.register_hook("on_session_delete", provider.on_session_delete)
    panel = Panel(provider, servers)
    for name in ("get", "check", "change", "badges", "reveal", "pick", "command", "output"):
        ctx.register_rpc(f"policy.{name}", getattr(panel, name))
    # dispatch: closing the network must not wait for the running command to end.
    ctx.register_command("sandbox", SandboxCommand(provider.chats, provider.settings, provider.active, provider.find_env, servers, provider.hermes_ports, provider.ask_seconds),
                         description="Chat rights: terminal, network, files", args_hint="status|terminal|host|mcp|search|wait|net|serve|attach|revoke|trust|quiet|stop",
                         busy_policy="dispatch")
    ctx.on_unload(provider.close_all)
