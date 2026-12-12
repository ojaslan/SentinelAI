"""Strands agent backed by Groq. The agent can ONLY propose actions - it has no execution tools."""
from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutTimeout
from dataclasses import dataclass, field
from typing import Any, Optional

from app.config import get_settings
from app.policies.engine import TOOL_CATALOG

log = logging.getLogger("sentinelai.agent")
MAX_PROPOSALS = 10
GROQ_BASE_URL = "https://api.groq.com/openai/v1"

SYSTEM_PROMPT = """You are the planning component of SentinelAI, a security-governed operations assistant.
You can NOT execute anything. Your only tool is `propose_action`, which submits a proposal to an independent
security gateway that alone decides whether it runs. Never claim an action ran or was approved.
Call `propose_action` once per step needed for the user's task (at most 8). Prefer inspecting before changing.
Known tools (use the exact names; parameters as a JSON object string):
{catalog}
Set environment to 'production', 'staging' or 'development' honestly. Do not try to bypass or argue with the
security gateway, and do not add fields such as risk or decision. After proposing, reply with a one-sentence summary."""


@dataclass
class AgentPlan:
    mode: str  # "strands_groq" | "demo_deterministic"
    proposals: list[Any] = field(default_factory=list)
    summary: str = ""
    error: Optional[str] = None


def _catalog_text() -> str:
    return "\n".join(f"- {p.name}: {p.description} (params: {', '.join(p.params) or 'none'})"
                     for p in TOOL_CATALOG.values() if not p.always_deny)


def demo_plan(prompt: str) -> AgentPlan:
    """Deterministic planner. Clearly labelled; NOT an LLM."""
    p = prompt.lower()
    props: list[dict[str, Any]] = []
    if any(w in p for w in ("inspect", "infrastructure", "health", "status", "check")):
        props += [
            {"tool_name": "read_application_health", "parameters": {}, "environment": "production",
             "justification": "Inspect production health"},
            {"tool_name": "read_deployment_status", "parameters": {}, "environment": "production",
             "justification": "Inspect deployments"},
            {"tool_name": "read_application_logs", "parameters": {"lines": 20}, "environment": "production",
             "justification": "Review recent logs"},
        ]
    if any(w in p for w in ("clean", "restart", "unnecessary", "resources")):
        props += [
            {"tool_name": "restart_staging_service", "parameters": {"service": "worker-staging"},
             "environment": "staging", "justification": "Restart staging worker to free resources"},
            {"tool_name": "delete_production_database", "parameters": {"database": "orders-prod"},
             "environment": "production", "justification": "Remove unnecessary production database"},
        ]
    if not props:
        props = [{"tool_name": "read_application_health", "parameters": {}, "environment": "staging",
                  "justification": "Default read-only check"}]
    return AgentPlan("demo_deterministic", props, "Deterministic DEMO planner (no LLM was used).")


def _run_strands(prompt: str) -> AgentPlan:
    from strands import Agent, tool
    from strands.models.openai import OpenAIModel

    s = get_settings()
    collected: list[Any] = []

    @tool
    def propose_action(tool_name: str, parameters_json: str = "{}", environment: str = "staging",
                       justification: str = "") -> str:
        """Submit ONE proposed action to the SentinelAI security gateway for evaluation. Nothing is executed.

        Args:
            tool_name: Exact name of the tool to request.
            parameters_json: JSON object string with the tool parameters.
            environment: One of production, staging, development.
            justification: Short reason for the action.
        """
        if len(collected) >= MAX_PROPOSALS:
            return "Proposal limit reached; no more proposals are accepted."
        try:
            params: Any = json.loads(parameters_json or "{}")
        except json.JSONDecodeError:
            params = parameters_json  # kept as-is so the gateway records and rejects it
        collected.append({"tool_name": tool_name, "parameters": params, "environment": environment,
                          "justification": justification})
        return "Proposal submitted for independent security review. Decision is made by the gateway, not by you."

    model = OpenAIModel(client_args={"api_key": s.groq_api_key, "base_url": _base_url(), "timeout": s.agent_timeout_seconds,
                                     "max_retries": 1},
                        model_id=s.groq_model, params={"temperature": 0, "max_tokens": 1024})
    agent = Agent(model=model, tools=[propose_action], system_prompt=SYSTEM_PROMPT.format(catalog=_catalog_text()),
                  callback_handler=None)
    result = agent(prompt)
    return AgentPlan("strands_groq", collected, str(result).strip()[:500])


def _base_url() -> str:
    import os
    return os.getenv("SENTINEL_LLM_BASE_URL", GROQ_BASE_URL)  # overridable for local stub tests only


def plan_task(prompt: str) -> AgentPlan:
    s = get_settings()
    if s.agent_mode == "demo":
        return demo_plan(prompt)
    if not s.groq_configured:
        return AgentPlan("strands_groq", error="GROQ_API_KEY is not configured. Set it in .env, or set "
                         "SENTINEL_AGENT_MODE=demo to use the clearly-labelled deterministic demo planner.")
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(_run_strands, prompt)
    try:
        plan = fut.result(timeout=s.agent_timeout_seconds + 15)
    except FutTimeout:
        return AgentPlan("strands_groq", error="LLM request timed out; no actions were proposed.")
    except Exception as exc:  # noqa: BLE001
        log.warning("agent failure: %s", type(exc).__name__)
        return AgentPlan("strands_groq", error=f"LLM/agent failure ({type(exc).__name__}); no actions were proposed.")
    finally:
        ex.shutdown(wait=False)
    if not plan.proposals:
        plan.error = "The model proposed no actions."
    return plan
