from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

import docker
import httpx
from requests.exceptions import RequestException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import (
  DockerIntegrationError,
  LokiIntegrationError,
  PrometheusIntegrationError,
  SourceConfigurationError,
  SourceNotFoundError,
  TraceIntegrationError,
)
from app.db.incident_source import IncidentSource
from app.db.user import User
from app.services.docker_service import (
  MAX_DOCKER_CONTAINERS,
  create_docker_client,
)
from app.services.loki_service import (
  LokiConnection,
  _get_loki_json,
  _request_headers as loki_request_headers,
  validate_loki_url,
)
from app.services.prometheus_service import (
  PrometheusConnection,
  _read_bounded_response as read_prometheus_response,
  _request_auth as prometheus_request_auth,
  validate_prometheus_url,
)
from app.services.project_service import get_accessible_project
from app.services.source_service import (
  get_project_source,
)
from app.services.trace_service import (
  TempoConnection,
  _get_tempo_json,
  query_tempo,
  validate_tempo_url,
  TraceQuery,
)

_DISCOVERY_TIMEOUT_SECONDS = 10
_RESOURCE_LOOKBACK = timedelta(hours=6)
_MAX_DISCOVERED_LABELS = 200
_MAX_DISCOVERED_VALUES = 100


def _connection(source: IncidentSource) -> Any:
  if source.source_type == "prometheus":
    return PrometheusConnection(
      base_url=source.prometheus_url or "",
      auth_type=source.prometheus_auth_type or "none",
      auth_ciphertext=source.prometheus_auth_ciphertext,
    )
  if source.source_type == "loki":
    return LokiConnection(
      base_url=source.loki_url or "",
      tenant_id=source.loki_tenant_id,
      auth_type=source.loki_auth_type or "none",
      auth_ciphertext=source.loki_auth_ciphertext,
    )
  if source.source_type == "traces":
    return TempoConnection(
      base_url=source.trace_url or "",
      tenant_id=source.trace_tenant_id,
      auth_type=source.trace_auth_type or "none",
      auth_ciphertext=source.trace_auth_ciphertext,
    )
  return None


def _parse_metadata(payload: Any) -> list[str]:
  if not isinstance(payload, dict) or payload.get("status") != "success":
    raise ValueError("provider returned an invalid discovery response")
  data = payload.get("data")
  if not isinstance(data, list) or any(not isinstance(item, str) for item in data):
    raise ValueError("provider returned invalid resource metadata")
  return sorted(set(data))[:_MAX_DISCOVERED_LABELS]


async def _discover_prometheus_labels(source: IncidentSource) -> list[str]:
  connection = _connection(source)
  validate_prometheus_url(connection.base_url)
  headers, auth = prometheus_request_auth(connection)
  try:
    async with httpx.AsyncClient(
      timeout=httpx.Timeout(_DISCOVERY_TIMEOUT_SECONDS),
      follow_redirects=False,
      trust_env=False,
    ) as client:
      async with client.stream(
        "GET",
        f"{connection.base_url.rstrip('/')}/api/v1/labels",
        headers={"Accept": "application/json", **headers},
        auth=auth,
      ) as response:
        if response.status_code in {401, 403}:
          raise PrometheusIntegrationError(
            502,
            "Prometheus rejected the configured credentials",
          )
        if response.status_code < 200 or response.status_code >= 300:
          raise PrometheusIntegrationError(502, "Prometheus label discovery failed")
        content = await read_prometheus_response(response)
  except PrometheusIntegrationError:
    raise
  except httpx.TimeoutException as error:
    raise PrometheusIntegrationError(504, "Prometheus discovery timed out") from error
  except httpx.RequestError as error:
    raise PrometheusIntegrationError(
      502,
      "Could not connect to the configured Prometheus instance",
    ) from error
  try:
    return _parse_metadata(json.loads(content))
  except (ValueError, TypeError) as error:
    raise PrometheusIntegrationError(502, "Prometheus returned invalid label metadata") from error


async def _discover_loki_labels(source: IncidentSource) -> list[str]:
  connection = _connection(source)
  validate_loki_url(connection.base_url)
  headers, auth = loki_request_headers(connection)
  now = datetime.now(UTC)
  params = {
    "start": str(int((now - _RESOURCE_LOOKBACK).timestamp() * 1_000_000_000)),
    "end": str(int(now.timestamp() * 1_000_000_000)),
  }
  try:
    async with httpx.AsyncClient(
      timeout=httpx.Timeout(settings.LOKI_QUERY_TIMEOUT_SECONDS),
      follow_redirects=False,
      trust_env=False,
    ) as client:
      payload = await _get_loki_json(
        client,
        f"{connection.base_url.rstrip('/')}/loki/api/v1/labels",
        params,
        headers,
        auth,
      )
    return _parse_metadata(payload)
  except LokiIntegrationError:
    raise
  except (ValueError, TypeError) as error:
    raise LokiIntegrationError(502, "Loki returned invalid label metadata") from error


async def _discover_tempo_attributes(source: IncidentSource) -> list[str]:
  connection = _connection(source)
  validate_tempo_url(connection.base_url)
  payload = await _get_tempo_json(
    connection,
    "/api/v2/search/tags",
    params={"limit": str(_MAX_DISCOVERED_LABELS)},
  )
  tags = payload.get("tagNames")
  if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
    raise TraceIntegrationError(502, "Tempo returned invalid resource metadata")
  return sorted(set(tags))[:_MAX_DISCOVERED_LABELS]


def _discover_docker_labels_sync() -> list[str]:
  client = create_docker_client()
  try:
    client.ping()
    containers = client.containers.list(
      all=True,
      limit=MAX_DOCKER_CONTAINERS + 1,
    )
    if len(containers) > MAX_DOCKER_CONTAINERS:
      raise DockerIntegrationError(
        503,
        "Docker discovery is incomplete because the daemon has more containers than the safe scan limit",
      )
    labels: set[str] = set()
    for container in containers:
      config = (container.attrs or {}).get("Config") or {}
      values = config.get("Labels") or {}
      if isinstance(values, dict):
        labels.update(key for key in values if isinstance(key, str))
    return sorted(labels)[:_MAX_DISCOVERED_LABELS]
  except DockerIntegrationError:
    raise
  except (docker.errors.DockerException, RequestException) as error:
    raise DockerIntegrationError(503, "Docker resource discovery failed") from error
  finally:
    client.close()


async def discover_source_resources(
  session: AsyncSession,
  project_id: uuid.UUID,
  source_id: uuid.UUID,
  user: User,
) -> dict[str, Any]:
  source = await get_project_source(session, project_id, source_id, user)
  if not source.enabled:
    raise SourceConfigurationError("Monitoring source is disabled")
  if source.source_type == "prometheus":
    labels = await _discover_prometheus_labels(source)
  elif source.source_type == "loki":
    labels = await _discover_loki_labels(source)
  elif source.source_type == "traces":
    labels = await _discover_tempo_attributes(source)
  elif source.source_type == "docker":
    labels = await asyncio.to_thread(_discover_docker_labels_sync)
  else:
    raise SourceConfigurationError(
      "Resource discovery is available only for Prometheus, Loki, Tempo, and Docker",
    )
  return {
    "source_id": source.id,
    "source_type": source.source_type,
    "labels": sorted(set(labels)),
    "values_returned": False,
    "detail": (
      "Label names are discovered from the configured provider. Values are "
      "not listed because that could disclose resources belonging to another project."
    ),
  }


def _provider_scope(source: IncidentSource) -> tuple[str, str | None]:
  def normalize_endpoint(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if ":" in hostname and not hostname.startswith("["):
      hostname = f"[{hostname}]"
    port = parsed.port
    if port is not None and not (
      (scheme == "http" and port == 80)
      or (scheme == "https" and port == 443)
    ):
      hostname = f"{hostname}:{port}"
    return f"{scheme}://{hostname}{parsed.path.rstrip('/')}"

  if source.source_type == "prometheus":
    return (normalize_endpoint(source.prometheus_url or ""), None)
  if source.source_type == "loki":
    return (normalize_endpoint(source.loki_url or ""), source.loki_tenant_id)
  if source.source_type == "traces":
    return (normalize_endpoint(source.trace_url or ""), source.trace_tenant_id)
  if source.source_type == "docker":
    return ("shared-local-docker-daemon", None)
  return ("", None)


async def _ensure_mapping_is_project_unique(
  session: AsyncSession,
  source: IncidentSource,
  mapping: dict[str, str],
) -> None:
  if source.source_type not in {"prometheus", "loki", "traces", "docker"}:
    return
  if source.source_type == "traces" and any(
    key.startswith("span.")
    for key in mapping
  ):
    raise SourceConfigurationError(
      "Tempo project mappings must use resource attributes, not span attributes",
    )
  endpoint, tenant_id = _provider_scope(source)
  peers = await session.scalars(
    select(IncidentSource).where(
      IncidentSource.id != source.id,
      IncidentSource.source_type == source.source_type,
      IncidentSource.enabled.is_(True),
    ),
  )
  for peer in peers:
    if peer.project_id == source.project_id:
      continue
    if _provider_scope(peer) != (endpoint, tenant_id):
      continue
    peer_mapping = peer.resource_mapping or {}
    if not peer_mapping:
      raise SourceConfigurationError(
        "Another project has an unmapped source on this provider; resource isolation cannot be verified",
      )
    if not any(
      key in peer_mapping and peer_mapping[key] != value
      for key, value in mapping.items()
    ):
      raise SourceConfigurationError(
        "Resource mapping overlaps another project's mapping on this provider",
      )


def _verify_docker_mapping_sync(mapping: dict[str, str]) -> bool:
  client = create_docker_client()
  try:
    client.ping()
    containers = client.containers.list(
      all=True,
      limit=MAX_DOCKER_CONTAINERS + 1,
    )
    if len(containers) > MAX_DOCKER_CONTAINERS:
      raise DockerIntegrationError(
        503,
        "Docker mapping verification is incomplete because the daemon exceeds the safe scan limit",
      )
    return any(
      all(
        ((container.attrs or {}).get("Config") or {}).get("Labels", {}).get(key)
        == value
        for key, value in mapping.items()
      )
      for container in containers
    )
  except DockerIntegrationError:
    raise
  except (docker.errors.DockerException, RequestException) as error:
    raise DockerIntegrationError(503, "Docker mapping verification failed") from error
  finally:
    client.close()


async def _verify_mapping_exists(source: IncidentSource) -> bool:
  mapping = source.resource_mapping or {}
  if not mapping:
    raise SourceConfigurationError("Configure a resource mapping before verification")
  if source.source_type == "prometheus":
    labels = set(await _discover_prometheus_labels(source))
    if not set(mapping).issubset(labels):
      return False
    connection = _connection(source)
    headers, auth = prometheus_request_auth(connection)
    selector = "{" + ",".join(
      f'{key}={json.dumps(value, ensure_ascii=False)}'
      for key, value in sorted(mapping.items())
    ) + "}"
    now = datetime.now(UTC)
    try:
      async with httpx.AsyncClient(
        timeout=httpx.Timeout(_DISCOVERY_TIMEOUT_SECONDS),
        follow_redirects=False,
        trust_env=False,
      ) as client:
        async with client.stream(
          "GET",
          f"{connection.base_url.rstrip('/')}/api/v1/series",
          params={
            "match[]": selector,
            "start": str((now - _RESOURCE_LOOKBACK).timestamp()),
            "end": str(now.timestamp()),
          },
          headers={"Accept": "application/json", **headers},
          auth=auth,
        ) as response:
          if response.status_code < 200 or response.status_code >= 300:
            raise PrometheusIntegrationError(
              502,
              "Prometheus mapping verification failed",
            )
          content = await read_prometheus_response(response)
    except PrometheusIntegrationError:
      raise
    except httpx.TimeoutException as error:
      raise PrometheusIntegrationError(504, "Prometheus mapping verification timed out") from error
    except httpx.RequestError as error:
      raise PrometheusIntegrationError(502, "Prometheus mapping verification failed") from error
    try:
      payload = json.loads(content)
    except ValueError as error:
      raise PrometheusIntegrationError(502, "Prometheus returned invalid series metadata") from error
    return (
      isinstance(payload, dict)
      and payload.get("status") == "success"
      and isinstance(payload.get("data"), list)
      and bool(payload["data"])
    )
  if source.source_type == "loki":
    labels = set(await _discover_loki_labels(source))
    if not set(mapping).issubset(labels):
      return False
    connection = _connection(source)
    headers, auth = loki_request_headers(connection)
    now = datetime.now(UTC)
    params = {
      "start": str(int((now - _RESOURCE_LOOKBACK).timestamp() * 1_000_000_000)),
      "end": str(int(now.timestamp() * 1_000_000_000)),
    }
    try:
      async with httpx.AsyncClient(
        timeout=httpx.Timeout(settings.LOKI_QUERY_TIMEOUT_SECONDS),
        follow_redirects=False,
        trust_env=False,
      ) as client:
        for key, value in mapping.items():
          payload = await _get_loki_json(
            client,
            f"{connection.base_url.rstrip('/')}/loki/api/v1/label/{quote(key, safe='')}/values",
            params,
            headers,
            auth,
          )
          values = payload.get("data")
          if not isinstance(values, list) or value not in values:
            return False
    except LokiIntegrationError:
      raise
    return True
  if source.source_type == "traces":
    labels = set(await _discover_tempo_attributes(source))
    if not set(mapping).issubset(labels):
      return False
    connection = _connection(source)
    now = datetime.now(UTC)
    service_name = mapping.get("service.name")
    attributes = {
      key: value for key, value in mapping.items() if key != "service.name"
    }
    result = await query_tempo(
      connection,
      TraceQuery(
        trace_id=None,
        service_name=service_name,
        span_status=None,
        resource_attributes=attributes,
        span_attributes={},
        start=now - _RESOURCE_LOOKBACK,
        end=now,
        limit=1,
      ),
    )
    return bool(result.traces)
  if source.source_type == "docker":
    labels = await asyncio.to_thread(_discover_docker_labels_sync)
    if not set(mapping).issubset(labels):
      return False
    return await asyncio.to_thread(_verify_docker_mapping_sync, mapping)
  raise SourceConfigurationError("This source type does not support resource mappings")


async def verify_source_resource_mapping(
  session: AsyncSession,
  project_id: uuid.UUID,
  source_id: uuid.UUID,
  user: User,
) -> IncidentSource:
  _project, role = await get_accessible_project(session, project_id, user)
  if role != "owner":
    raise SourceConfigurationError("Only project owners can verify resource mappings")
  source = await session.scalar(
    select(IncidentSource)
    .where(
      IncidentSource.id == source_id,
      IncidentSource.project_id == project_id,
    )
    .with_for_update(),
  )
  if source is None:
    raise SourceNotFoundError("Source not found in this project")
  if not source.enabled:
    raise SourceConfigurationError("Monitoring source is disabled")
  try:
    await _ensure_mapping_is_project_unique(
      session,
      source,
      source.resource_mapping or {},
    )
    verified = await _verify_mapping_exists(source)
  except (
    DockerIntegrationError,
    LokiIntegrationError,
    PrometheusIntegrationError,
    SourceConfigurationError,
    TraceIntegrationError,
  ):
    source.resource_mapping_status = "unavailable"
    source.resource_mapping_verified_at = None
    await session.commit()
    raise
  if not verified:
    source.resource_mapping_status = "unavailable"
    source.resource_mapping_verified_at = None
    await session.commit()
    raise SourceConfigurationError(
      "The configured resource mapping was not found in recent provider data",
    )
  source.resource_mapping_status = "verified"
  source.resource_mapping_verified_at = datetime.now(UTC)
  await session.commit()
  await session.refresh(source)
  return source
