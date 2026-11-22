from __future__ import annotations

from typing import TypedDict


class ConnectorCapability(TypedDict):
  connector_id: str
  capabilities: tuple[str, ...]
  evidence_types: tuple[str, ...]
  configurable: bool
  verification: str
  limitations: tuple[str, ...]


CONNECTOR_REGISTRY: dict[str, ConnectorCapability] = {
  "github": {
    "connector_id": "github_app",
    "capabilities": ("repository_metadata", "source_code", "workflow_failures"),
    "evidence_types": ("github_workflow_event", "github_context"),
    "configurable": True,
    "verification": "installation_token_and_repository_api",
    "limitations": ("workflow_run events only; no workflow_job event processing",),
  },
  "prometheus": {
    "connector_id": "prometheus",
    "capabilities": ("metrics", "resource_discovery", "health_checks"),
    "evidence_types": ("prometheus_metrics",),
    "configurable": True,
    "verification": "mapped_project_metric_query",
    "limitations": ("Requires a verified project resource mapping",),
  },
  "loki": {
    "connector_id": "loki",
    "capabilities": ("logs", "resource_discovery"),
    "evidence_types": ("loki_logs",),
    "configurable": True,
    "verification": "mapped_project_log_query",
    "limitations": ("Requires a verified project resource mapping",),
  },
  "tempo": {
    "connector_id": "tempo",
    "capabilities": ("traces", "resource_discovery"),
    "evidence_types": ("tempo_traces",),
    "configurable": True,
    "verification": "mapped_project_trace_query",
    "limitations": ("Requires a verified project resource mapping",),
  },
  "docker": {
    "connector_id": "docker",
    "capabilities": ("containers", "container_logs", "resource_discovery"),
    "evidence_types": ("docker_container", "docker_logs"),
    "configurable": True,
    "verification": "verified_project_container_mapping",
    "limitations": ("Requires reachable Docker API and verified container labels",),
  },
  "alertmanager": {
    "connector_id": "alertmanager_webhook",
    "capabilities": ("alerts", "incident_lifecycle"),
    "evidence_types": ("alertmanager_alert",),
    "configurable": True,
    "verification": "authenticated_mapped_alert_delivery",
    "limitations": ("Receives notifications; does not query Prometheus",),
  },
  "grafana": {
    "connector_id": "grafana_webhook",
    "capabilities": ("alerts", "incident_lifecycle"),
    "evidence_types": ("grafana_alert",),
    "configurable": True,
    "verification": "authenticated_mapped_alert_delivery",
    "limitations": ("Receives notifications; does not query Grafana dashboards",),
  },
}


def supported_connectors() -> list[dict[str, object]]:
  return [
    {
      "integration": name,
      **capability,
    }
    for name, capability in CONNECTOR_REGISTRY.items()
  ]
