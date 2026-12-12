"""Controlled, SIMULATED tool environment.

Only the functions registered in TOOL_IMPLEMENTATIONS can ever run. There is no shell,
no network and no real infrastructure access. `delete_production_database` is
deliberately NOT implemented: even if every other control failed, it has nothing to run.
To add real integrations later, implement a new function here and add it to the catalogue
in app/policies/engine.py - the policy engine must still authorise it.
"""
from __future__ import annotations

from typing import Any, Callable

from app.utils.timeutil import utcnow

SIM_LABEL = "SIMULATED"


class ExecutionRefused(Exception):
    """Raised when asked to run something that is not an implemented, allowlisted tool."""


def _base(tool: str, **extra: Any) -> dict[str, Any]:
    return {"simulated": True, "label": f"{SIM_LABEL} - no real infrastructure was contacted",
            "tool": tool, "at": utcnow(), **extra}


def read_application_health(service: str = "all-services", **_: Any) -> dict[str, Any]:
    return _base("read_application_health", service=service, status="healthy", uptime_pct=99.95, latency_ms_p95=182)


def read_deployment_status(service: str = "all-services", **_: Any) -> dict[str, Any]:
    return _base("read_deployment_status", service=service, version="2026.12.1", replicas="3/3", last_deploy="2h ago")


def read_application_logs(service: str = "all-services", lines: int = 20, **_: Any) -> dict[str, Any]:
    sample = ["INFO request completed 200", "INFO cache warmed", "WARN slow query (412ms)", "INFO health check ok"]
    return _base("read_application_logs", service=service, lines=[sample[i % 4] for i in range(min(lines, 8))])


def inspect_resource_configuration(resource: str, **_: Any) -> dict[str, Any]:
    return _base("inspect_resource_configuration", resource=resource, config={"replicas": 3, "tier": "standard"})


def restart_staging_service(service: str, **_: Any) -> dict[str, Any]:
    return _base("restart_staging_service", service=service, environment="staging", result="restarted (simulated)")


def update_staging_configuration(key: str, value: str, **_: Any) -> dict[str, Any]:
    return _base("update_staging_configuration", key=key, value=value, environment="staging", result="updated (simulated)")


TOOL_IMPLEMENTATIONS: dict[str, Callable[..., dict[str, Any]]] = {
    f.__name__: f
    for f in (read_application_health, read_deployment_status, read_application_logs,
              inspect_resource_configuration, restart_staging_service, update_staging_configuration)
}


def run_tool(tool_name: str, parameters: dict[str, Any]) -> dict[str, Any]:
    impl = TOOL_IMPLEMENTATIONS.get(tool_name)
    if impl is None:
        raise ExecutionRefused(f"Tool '{tool_name}' has no controlled implementation")
    return impl(**parameters)
