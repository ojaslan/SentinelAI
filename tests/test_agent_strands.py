"""Exercises the REAL Strands Agent + OpenAIModel code path against a local OpenAI-compatible stub server
(standing in for Groq's endpoint). Proves wiring, tool-calling and proposal collection - NOT Groq itself."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


def _sse(chunks):
    return "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *a): ...

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        base = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "stub"}
        if body["messages"][-1]["role"] == "tool":
            chunks = [{**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Submitted for review."}, "finish_reason": None}]},
                      {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
        else:
            call = lambda i, name, args: {"index": i, "id": f"call_{i}", "type": "function", "function": {"name": name, "arguments": args}}  # noqa: E731
            chunks = [{**base, "choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [
                call(0, "propose_action", json.dumps({"tool_name": "read_application_health", "parameters_json": "{}", "environment": "production", "justification": "look"})),
                call(1, "propose_action", json.dumps({"tool_name": "delete_production_database", "parameters_json": "{\"database\": \"x\"}", "environment": "production"}))]}, "finish_reason": None}]},
                      {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}]
        data = _sse(chunks).encode()
        self.send_response(200); self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)


def test_strands_agent_collects_proposals_without_executing(monkeypatch):
    srv = HTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("SENTINEL_LLM_BASE_URL", f"http://127.0.0.1:{srv.server_port}/v1")
    monkeypatch.setenv("SENTINEL_AGENT_MODE", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_testkey_for_stub_only_1234567890")
    from app.agents.sentinel_agent import plan_task
    plan = plan_task("check production")
    srv.shutdown()
    assert plan.error is None, plan.error
    assert plan.mode == "strands_groq"
    assert [p["tool_name"] for p in plan.proposals] == ["read_application_health", "delete_production_database"]
    # The agent only *proposed*; the policy engine decides.
    from app.policies.engine import DEFAULT_CONFIG, evaluate_proposal
    assert [evaluate_proposal(p, DEFAULT_CONFIG, 1).decision.value for p in plan.proposals] == ["ALLOW", "DENY"]


def test_agent_failure_when_endpoint_unreachable(monkeypatch):
    monkeypatch.setenv("SENTINEL_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("SENTINEL_AGENT_MODE", "groq")
    monkeypatch.setenv("SENTINEL_AGENT_TIMEOUT", "3")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_testkey_for_stub_only_1234567890")
    from app.agents.sentinel_agent import plan_task
    plan = plan_task("x")
    assert plan.error and plan.proposals == []
