"""A real AIAgent with the real plugin loader; only the model is a local stub that replays scripted tool calls."""
import http.server, json, os, sys, threading
from pathlib import Path

HH = Path(os.environ["HERMES_HOME"]).resolve()
assert "srtbox-home" in str(HH), "refusing to run against a real HERMES_HOME"


def write_config(settings, extra=""):
    (HH / "plugins").mkdir(exist_ok=True)
    link = HH / "plugins" / "srtbox"
    if not link.is_symlink():
        link.symlink_to(Path(os.environ["SRTBOX_TEST_ROOT"]))
    (HH / "config.yaml").write_text(("" if "display:" in extra else "display:\n  language: ru\n") + "terminal:\n  backend: srtbox\nplugins:\n  enabled: [srtbox]\n  entries:\n    srtbox:\n      settings: "
                                    + json.dumps(settings) + "\n" + extra)


class Model:
    """``script`` is a list of steps: (tool, args) or a final text."""
    def __init__(self):
        self.script, self.seen = [], []
        model = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def _json(self, obj):
                b = json.dumps(obj).encode(); self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_GET(self): self._json({"object": "list", "data": [{"id": "stub", "object": "model", "context_length": 200000}]})
            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); model.seen.append(req)
                step = model.script.pop(0) if req.get("tools") and model.script else "done"
                msg = {"role": "assistant", "content": step} if isinstance(step, str) else {"role": "assistant", "content": None, "tool_calls": [
                    {"index": 0, "id": f"call_{len(model.seen)}", "type": "function", "function": {"name": step[0], "arguments": json.dumps(step[1])}}]}
                fin = "stop" if isinstance(step, str) else "tool_calls"
                base = {"id": "x", "created": 1, "model": "stub"}; usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                if not req.get("stream"):
                    return self._json({**base, "object": "chat.completion", "choices": [{"index": 0, "message": msg, "finish_reason": fin}], "usage": usage})
                self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Connection", "close"); self.end_headers()
                for ch in ({"delta": msg, "finish_reason": None}, {"delta": {}, "finish_reason": fin}):
                    self.wfile.write(b"data: " + json.dumps({**base, "object": "chat.completion.chunk", "choices": [{"index": 0, **ch}], "usage": usage}).encode() + b"\n\n")
                self.wfile.write(b"data: [DONE]\n\n"); self.close_connection = True
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); self.url = f"http://127.0.0.1:{self.srv.server_port}/v1"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def make_agent(model, sid, **kw):
    from run_agent import AIAgent
    return AIAgent(base_url=model.url, api_key="stub", provider="custom", api_mode="chat_completions", model="stub", session_id=sid, quiet_mode=True,
                   skip_context_files=True, skip_memory=True, skip_background_review=True, platform="local", max_iterations=20, **kw)


def run(model, agent, *steps):
    """Play the steps in one turn; returns each tool's result as the model saw it."""
    from gateway.session_context import clear_session_vars, set_session_vars
    model.script = [*steps, "done"]
    tok = set_session_vars(platform="local", session_key=f"key-{agent.session_id}", session_id=agent.session_id, cwd=os.environ.get("TERMINAL_CWD", ""))
    try: out = agent.run_conversation("go", task_id=agent.session_id)
    finally: clear_session_vars(tok)
    tools = [m for m in out["messages"] if m["role"] == "tool"]
    return [m["content"] for m in tools[-len(steps):]]
