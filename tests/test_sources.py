import base64
import asyncio
import json
import os
import secrets
import socket
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379")
os.environ.setdefault("JWT_ACCESS_SECRET_KEY", "test-access-secret-not-for-production-000001")
os.environ.setdefault("JWT_REFRESH_SECRET_KEY", "test-refresh-secret-not-for-production-000002")
os.environ.setdefault("OTP_HASH_SECRET_KEY", "test-otp-hmac-secret-not-for-production-000003")

import pytest
import pytest_asyncio
import httpx
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import event, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import docker as docker_api
from app.db import (
  auth,
  environment,
  incident_source,
  project_membership,
  user,
)
from app.db.base import Base
from app.db.database import get_db
from app.db.environment import Environment
from app.db.incident import Incident, IncidentEvidence
from app.db.incident_source import AlertmanagerAlert, IncidentSource, SourceEvent
from app.db.investigation_run import InvestigationRun
from app.db.monitoring_investigation_job import MonitoringInvestigationJob
from app.db.github import (
  GitHubInstallation,
  GitHubRepository,
  GitHubWebhookEvent,
)
from app.db.project_membership import ProjectMembership
from app.db.redis import get_redis
from app.db.user import User
from app.main import app
from app.core.config import settings
from app.core.exceptions import (
  PrometheusIntegrationError,
  SourceNotFoundError,
)
from app.schemas.prometheus_schema import (
  PrometheusInstantQueryRequest,
  PrometheusQueryResult,
)
from app.services import (
  incident_investigation_service,
  loki_service,
  prometheus_service,
  resource_mapping_service,
  trace_service,
)
from app.services.monitoring_investigation_worker import (
  _claim_next_job,
  _record_job_failure,
)
from app.services import monitoring_investigation_worker
from app.services.investigation_run_service import complete_agent_investigation_run
from app.services.source_service import get_project_prometheus_source
from app.tools.contracts import ToolContext
from app.tools.registry import create_tool_registry
from app.utils.jwt import create_access_token


def test_webhook_openapi_documents_body_and_source_bearer_credential():
  operation = app.openapi()["paths"]["/webhooks/sources/{source_id}"]["post"]

  request_body = operation["requestBody"]
  assert request_body["required"] is True
  schema = request_body["content"]["application/json"]["schema"]
  assert schema["properties"]["title"]["type"] == "string"
  assert schema["required"] == ["title"]
  assert request_body["content"]["application/json"]["example"]["title"]

  assert operation["security"] == [{"SourceCredential": []}]
  security_scheme = app.openapi()["components"]["securitySchemes"]["SourceCredential"]
  assert security_scheme == {
    "type": "http",
    "scheme": "bearer",
    "description": (
      "Bearer credential returned when the project source is created."
    ),
  }


class FakeRedis:
  def __init__(self):
    self.counts: dict[str, int] = {}

  async def eval(self, _script: str, _key_count: int, key: str, *_args):
    self.counts[key] = self.counts.get(key, 0) + 1
    return self.counts[key]


@pytest_asyncio.fixture
async def source_client(tmp_path):
  test_database_url = os.getenv("OPSPILOT_TEST_DATABASE_URL")
  schema_name = f"test_{uuid.uuid4().hex}"
  if test_database_url:
    engine = create_async_engine(
      test_database_url,
      execution_options={"schema_translate_map": {None: schema_name}},
    )
  else:
    engine = create_async_engine(
      f"sqlite+aiosqlite:///{tmp_path / 'sources.sqlite3'}",
    )

    @event.listens_for(engine.sync_engine, "connect")
    def enable_sqlite_foreign_keys(connection, _connection_record):
      cursor = connection.cursor()
      cursor.execute("PRAGMA foreign_keys=ON")
      cursor.close()
      connection.create_function(
        "btrim",
        1,
        lambda value: value.strip(" ") if value is not None else None,
        deterministic=True,
      )

  async with engine.begin() as connection:
    if test_database_url:
      await connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
    await connection.run_sync(Base.metadata.create_all)

  session_factory = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
  )
  fake_redis = FakeRedis()

  async def override_database():
    async with session_factory() as session:
      yield session

  original_overrides = app.dependency_overrides.copy()
  app.dependency_overrides[get_db] = override_database
  app.dependency_overrides[get_redis] = lambda: fake_redis

  transport = ASGITransport(app=app, client=(f"source-test-{uuid.uuid4().hex}", 40000))
  async with AsyncClient(transport=transport, base_url="http://testserver") as client:
    yield client, session_factory, fake_redis

  app.dependency_overrides.clear()
  app.dependency_overrides.update(original_overrides)
  if test_database_url:
    async with engine.begin() as connection:
      await connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
  await engine.dispose()


async def _create_user(
  session_factory: async_sessionmaker[AsyncSession],
  label: str,
) -> User:
  async with session_factory() as session:
    user = User(
      email=f"{label}-{secrets.token_hex(8)}@example.com",
      display_name=label,
      password_hash="test-hash",
      email_verified=True,
    )
    session.add(user)
    await session.commit()
    return user


def _headers(user: User) -> dict[str, str]:
  return {"Authorization": f"Bearer {create_access_token(user.id)}"}


async def _create_project(
  client: AsyncClient,
  owner: User,
  name: str,
) -> uuid.UUID:
  response = await client.post(
    "/projects",
    json={"name": name},
    headers=_headers(owner),
  )
  assert response.status_code == 201
  return uuid.UUID(response.json()["id"])

async def _create_member(
  session_factory: async_sessionmaker[AsyncSession],
  project_id: uuid.UUID,
  member: User,
) -> None:
  async with session_factory() as session:
    session.add(
      ProjectMembership(
        project_id=project_id,
        user_id=member.id,
        role="member",
      ),
    )
    await session.commit()


async def _create_source(
  client: AsyncClient,
  project_id: uuid.UUID,
  owner: User,
  *,
  name: str = "Production alerts",
  environment_id: uuid.UUID | None = None,
  source_type: str = "generic_webhook",
  resource_mapping: dict[str, str] | None = None,
):
  if resource_mapping is None and source_type in {
    "alertmanager",
    "docker",
    "grafana",
    "loki",
  }:
    resource_mapping = {"service": "api"}
  return await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": name,
      "source_type": source_type,
      "environment_id": str(environment_id) if environment_id else None,
      **(
        {"resource_mapping": resource_mapping}
        if resource_mapping is not None
        else {}
      ),
      **({"loki_url": "https://loki.test"} if source_type == "loki" else {}),
    },
    headers=_headers(owner),
  )


async def _mark_resource_mapping_verified(
  session_factory: async_sessionmaker[AsyncSession],
  source_id: uuid.UUID,
) -> None:
  async with session_factory() as session:
    source = await session.get(IncidentSource, source_id)
    assert source is not None
    assert source.resource_mapping
    source.resource_mapping_status = "verified"
    source.resource_mapping_verified_at = datetime.now(UTC)
    await session.commit()


def _alertmanager_payload(
  *alerts: dict,
  group_key: str = "test-group",
) -> dict:
  return {
    "receiver": "opspilot",
    "status": "firing",
    "version": "4",
    "groupKey": group_key,
    "groupLabels": {},
    "commonLabels": {},
    "commonAnnotations": {},
    "externalURL": "http://alertmanager.test",
    "alerts": list(alerts),
  }


def _alertmanager_alert(
  fingerprint: str,
  *,
  status: str = "firing",
  name: str = "HighCPU",
  severity: str = "critical",
  starts_at: str = "2026-10-22T08:00:00Z",
  ends_at: str = "0001-01-01T00:00:00Z",
  summary: str = "CPU usage is high",
  labels: dict[str, str] | None = None,
) -> dict:
  return {
    "status": status,
    "labels": {
      "alertname": name,
      "severity": severity,
      "instance": "server-01",
      "service": "api",
      **(labels or {}),
    },
    "annotations": {
      "summary": summary,
      "description": "Production CPU is above threshold",
    },
    "startsAt": starts_at,
    "endsAt": ends_at,
    "generatorURL": "http://prometheus.test/graph",
    "fingerprint": fingerprint,
  }


def _grafana_alert(
  fingerprint: str,
  *,
  status: str = "firing",
  ends_at: str = "0001-01-01T00:00:00Z",
) -> dict:
  return {
    "status": status,
    "labels": {
      "alertname": "HighCPU",
      "severity": "critical",
      "instance": "server-01",
      "service": "api",
    },
    "annotations": {
      "summary": "CPU usage exceeded 90%",
      "description": "Production CPU is above threshold.",
    },
    "startsAt": "2026-10-22T08:00:00Z",
    "endsAt": ends_at,
    "generatorURL": "https://grafana.example/alerting/rule",
    "fingerprint": fingerprint,
    "dashboardURL": "https://grafana.example/d/abc",
    "panelURL": "https://grafana.example/d/abc?viewPanel=1",
    "silenceURL": "https://grafana.example/alerting/silence/new",
    "imageURL": "https://grafana.example/render/panel.png",
    "values": {"A": 95.2},
  }


def _grafana_payload(alert: dict) -> dict:
  return {
    "receiver": "OpsPilot",
    "status": alert["status"],
    "orgId": 1,
    "version": "1",
    "groupKey": '{}:{alertname="HighCPU"}',
    "groupLabels": {"alertname": "HighCPU"},
    "commonLabels": {"severity": "critical"},
    "commonAnnotations": {"summary": "CPU usage exceeded 90%"},
    "externalURL": "https://grafana.example/",
    "alerts": [alert],
  }


@pytest.mark.asyncio
async def test_source_creation_returns_one_time_credential_and_is_project_scoped(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "owner")
  member = await _create_user(session_factory, "member")
  outsider = await _create_user(session_factory, "outsider")
  project_id = await _create_project(client, owner, "Payments")
  await _create_member(session_factory, project_id, member)

  created = await _create_source(client, project_id, owner)
  assert created.status_code == 201
  payload = created.json()
  credential = payload["credential"]
  source_id = uuid.UUID(payload["id"])
  assert payload["project_id"] == str(project_id)
  assert payload["enabled"] is True
  assert payload["resource_mapping"] is None
  assert payload["resource_mapping_status"] == "unverified"

  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(member),
  )
  assert listed.status_code == 200
  assert len(listed.json()) == 1
  assert "credential" not in listed.json()[0]

  member_create = await _create_source(client, project_id, member, name="member")
  outsider_list = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(outsider),
  )
  assert member_create.status_code == 403
  assert outsider_list.status_code == 404

  async with session_factory() as session:
    source = await session.get(IncidentSource, source_id)
  assert source is not None
  assert source.credential_hash != credential
  assert len(source.credential_hash) == 64


@pytest.mark.asyncio
async def test_resource_mapping_is_project_scoped_and_changes_reset_verification(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "mapping-owner")
  project_id = await _create_project(client, owner, "Mapped project")
  created = await _create_source(client, project_id, owner)
  source_id = created.json()["id"]
  async with session_factory() as session:
    source = await session.get(IncidentSource, uuid.UUID(source_id))
    assert source is not None
    source.resource_mapping_status = "verified"
    source.resource_mapping_verified_at = datetime.now(UTC)
    await session.commit()

  mapped = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"resource_mapping": {"service.name": "portfolio-api"}},
    headers=_headers(owner),
  )
  invalid = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"resource_mapping": {"service.name": "  "}},
    headers=_headers(owner),
  )

  assert mapped.status_code == 200
  assert mapped.json()["resource_mapping"] == {
    "service.name": "portfolio-api",
  }
  assert mapped.json()["resource_mapping_status"] == "unverified"
  assert mapped.json()["resource_mapping_verified_at"] is None
  assert invalid.status_code == 422


@pytest.mark.asyncio
async def test_resource_discovery_and_mapping_verification_use_provider_data(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test:9090")
  owner = await _create_user(session_factory, "mapping-verify-owner")
  project_id = await _create_project(client, owner, "Mapping verification")
  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Prometheus source",
      "source_type": "prometheus",
      "prometheus_url": "http://prometheus.test:9090",
      "resource_mapping": {"job": "portfolio-api"},
    },
    headers=_headers(owner),
  )
  source_id = created.json()["id"]
  monkeypatch.setattr(
    resource_mapping_service,
    "_discover_prometheus_labels",
    lambda _source: asyncio.sleep(0, result=["job", "instance"]),
  )
  monkeypatch.setattr(
    resource_mapping_service,
    "_verify_mapping_exists",
    lambda _source: asyncio.sleep(0, result=True),
  )

  discovered = await client.get(
    f"/projects/{project_id}/sources/{source_id}/resources",
    headers=_headers(owner),
  )
  verified = await client.post(
    f"/projects/{project_id}/sources/{source_id}/resource-mapping/verify",
    headers=_headers(owner),
  )
  changed = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"resource_mapping": {"job": "different-service"}},
    headers=_headers(owner),
  )

  assert created.status_code == 201
  assert discovered.status_code == 200
  assert discovered.json()["labels"] == ["instance", "job"]
  assert discovered.json()["values_returned"] is False
  assert verified.status_code == 200
  assert verified.json()["resource_mapping_status"] == "verified"
  assert changed.status_code == 200
  assert changed.json()["resource_mapping_status"] == "unverified"
  assert changed.json()["resource_mapping_verified_at"] is None


@pytest.mark.asyncio
async def test_overlapping_provider_mapping_cannot_be_verified_across_projects(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test:9090")
  owner = await _create_user(session_factory, "mapping-overlap-owner")
  project_ids = [
    await _create_project(client, owner, "First monitoring project"),
    await _create_project(client, owner, "Second monitoring project"),
  ]
  sources = []
  for index, project_id in enumerate(project_ids):
    sources.append(
      await client.post(
        f"/projects/{project_id}/sources",
        json={
          "name": f"Prometheus {index}",
          "source_type": "prometheus",
          "prometheus_url": (
            "http://prometheus.test:9090"
            if index == 0
            else "http://prometheus.test:9090/"
          ),
          "resource_mapping": {"service": "shared"},
        },
        headers=_headers(owner),
      ),
    )
  provider_check = AsyncMock(return_value=True)
  monkeypatch.setattr(
    resource_mapping_service,
    "_verify_mapping_exists",
    provider_check,
  )

  verification = await client.post(
    f"/projects/{project_ids[0]}/sources/{sources[0].json()['id']}"
    "/resource-mapping/verify",
    headers=_headers(owner),
  )

  assert verification.status_code == 409
  assert "overlaps another project's mapping" in verification.json()["detail"]
  provider_check.assert_not_awaited()


@pytest.mark.asyncio
async def test_source_lifecycle_get_patch_enable_and_safe_delete(source_client):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "lifecycle-owner")
  member = await _create_user(session_factory, "lifecycle-member")
  outsider = await _create_user(session_factory, "lifecycle-outsider")
  project_id = await _create_project(client, owner, "Source lifecycle")
  other_project_id = await _create_project(client, owner, "Other source project")
  await _create_member(session_factory, project_id, member)

  created = await _create_source(client, project_id, owner)
  source_id = created.json()["id"]
  detail = await client.get(
    f"/projects/{project_id}/sources/{source_id}",
    headers=_headers(member),
  )
  hidden = await client.get(
    f"/projects/{project_id}/sources/{source_id}",
    headers=_headers(outsider),
  )
  cross_project = await client.get(
    f"/projects/{other_project_id}/sources/{source_id}",
    headers=_headers(owner),
  )
  member_patch = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"name": "Member cannot rename"},
    headers=_headers(member),
  )
  member_delete = await client.delete(
    f"/projects/{project_id}/sources/{source_id}",
    headers=_headers(member),
  )
  disabled = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"enabled": False},
    headers=_headers(owner),
  )
  enabled = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"enabled": True},
    headers=_headers(owner),
  )
  renamed = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"name": "Renamed source"},
    headers=_headers(owner),
  )
  unsupported_field = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"source_type": "docker"},
    headers=_headers(owner),
  )

  assert created.status_code == 201
  assert detail.status_code == 200
  assert detail.json()["id"] == source_id
  assert "credential" not in detail.json()
  assert hidden.status_code == 404
  assert cross_project.status_code == 404
  assert member_patch.status_code == 403
  assert member_delete.status_code == 403
  assert disabled.status_code == 200
  assert disabled.json()["enabled"] is False
  assert enabled.status_code == 200
  assert enabled.json()["enabled"] is True
  assert renamed.status_code == 200
  assert renamed.json()["name"] == "Renamed source"
  assert unsupported_field.status_code == 422

  duplicate = await _create_source(
    client,
    project_id,
    owner,
    name="Existing source",
  )
  conflict = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"name": "Existing source"},
    headers=_headers(owner),
  )
  unused_delete = await client.delete(
    f"/projects/{project_id}/sources/{duplicate.json()['id']}",
    headers=_headers(owner),
  )
  after_delete = await client.get(
    f"/projects/{project_id}/sources/{duplicate.json()['id']}",
    headers=_headers(owner),
  )
  assert duplicate.status_code == 201
  assert conflict.status_code == 409
  assert unused_delete.status_code == 204
  assert after_delete.status_code == 404

  evidence_source = await _create_source(
    client,
    project_id,
    owner,
    name="Evidence source",
  )
  incident = await client.post(
    f"/projects/{project_id}/incidents",
    json={"incident_type": "manual", "title": "Evidence-linked incident"},
    headers=_headers(owner),
  )
  async with session_factory() as session:
    session.add(
      IncidentEvidence(
        incident_id=uuid.UUID(incident.json()["id"]),
        incident_source_id=uuid.UUID(evidence_source.json()["id"]),
        evidence_type="loki_logs",
        original_content={},
        normalized_content={},
      ),
    )
    await session.commit()
  evidence_delete = await client.delete(
    f"/projects/{project_id}/sources/{evidence_source.json()['id']}",
    headers=_headers(owner),
  )
  assert incident.status_code == 201
  assert evidence_delete.status_code == 409

  received = await client.post(
    f"/webhooks/sources/{source_id}",
    json={"title": "Source history"},
    headers={"Authorization": f"Bearer {created.json()['credential']}"},
  )
  blocked_delete = await client.delete(
    f"/projects/{project_id}/sources/{source_id}",
    headers=_headers(owner),
  )
  assert received.status_code == 201
  assert blocked_delete.status_code == 409
  assert "disable it instead" in blocked_delete.json()["detail"]
  async with session_factory() as session:
    source = await session.get(IncidentSource, uuid.UUID(source_id))
    events = list(
      await session.scalars(
        select(SourceEvent).where(SourceEvent.source_id == uuid.UUID(source_id)),
      ),
    )
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.source_event_id == events[0].id,
        ),
      ),
    )
  assert source is not None
  assert len(events) == 1
  assert len(evidence) == 1


@pytest.mark.asyncio
async def test_source_environment_must_belong_to_selected_project(source_client):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "owner")
  first_project = await _create_project(client, owner, "Project One")
  second_project = await _create_project(client, owner, "Project Two")
  async with session_factory() as session:
    environment = Environment(
      project_id=second_project,
      name="Production",
      environment_type="production",
    )
    session.add(environment)
    await session.commit()
    environment_id = environment.id

  response = await _create_source(
    client,
    first_project,
    owner,
    environment_id=environment_id,
  )
  assert response.status_code == 404


@pytest.mark.asyncio
async def test_prometheus_source_configuration_is_project_scoped_and_allowlisted(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test:9090")
  owner = await _create_user(session_factory, "prometheus-owner")
  member = await _create_user(session_factory, "prometheus-member")
  project_id = await _create_project(client, owner, "Prometheus project")
  other_project_id = await _create_project(client, owner, "Other Prometheus project")
  await _create_member(session_factory, project_id, member)

  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Production Prometheus",
      "source_type": "prometheus",
      "prometheus_url": "http://prometheus.test:9090",
      "resource_mapping": {"job": "api"},
    },
    headers=_headers(owner),
  )
  assert created.status_code == 201
  assert created.json()["source_type"] == "prometheus"
  assert created.json()["prometheus_url"] == "http://prometheus.test:9090"
  assert "credential" in created.json()
  source_id = uuid.UUID(created.json()["id"])

  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(member),
  )
  member_update = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/prometheus",
    json={"prometheus_url": "https://prometheus.test:9090"},
    headers=_headers(member),
  )
  cross_project_update = await client.patch(
    f"/projects/{other_project_id}/sources/{source_id}/prometheus",
    json={"prometheus_url": "https://prometheus.test:9090"},
    headers=_headers(owner),
  )
  updated = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/prometheus",
    json={
      "prometheus_url": "https://prometheus.test:9090/prometheus",
    },
    headers=_headers(owner),
  )

  assert listed.status_code == 200
  assert listed.json()[0]["prometheus_url"] == "http://prometheus.test:9090"
  assert member_update.status_code == 403
  assert cross_project_update.status_code == 404
  assert updated.status_code == 200
  assert updated.json()["prometheus_url"] == (
    "https://prometheus.test:9090/prometheus"
  )
  assert updated.json()["enabled"] is True
  await _mark_resource_mapping_verified(session_factory, source_id)
  async with session_factory() as session:
    source = await get_project_prometheus_source(
      session,
      project_id,
      source_id,
      member,
    )
    assert source.prometheus_url == "https://prometheus.test:9090/prometheus"
    with pytest.raises(SourceNotFoundError):
      await get_project_prometheus_source(
        session,
        other_project_id,
        source_id,
        owner,
      )


@pytest.mark.asyncio
async def test_prometheus_source_rejects_untrusted_or_unconfigured_endpoints(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test:9090")
  owner = await _create_user(session_factory, "prometheus-validation-owner")
  project_id = await _create_project(client, owner, "Prometheus validation")
  source_url = f"/projects/{project_id}/sources"

  rejected_host = await client.post(
    source_url,
    json={
      "name": "Untrusted Prometheus",
      "source_type": "prometheus",
      "prometheus_url": "http://other.test:9090",
    },
    headers=_headers(owner),
  )
  assert rejected_host.status_code == 422

  for unsafe_url in (
    "https://user:password@prometheus.test:9090",
    "https://prometheus.test:9090/api?query=up",
    "https://prometheus.test:9090/api#fragment",
  ):
    response = await client.post(
      source_url,
      json={
        "name": "Unsafe Prometheus URL",
        "source_type": "prometheus",
        "prometheus_url": unsafe_url,
      },
      headers=_headers(owner),
    )
    assert response.status_code == 422

  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "")
  unconfigured_allowlist = await client.post(
    source_url,
    json={
      "name": "Unconfigured Prometheus",
      "source_type": "prometheus",
      "prometheus_url": "https://prometheus.test:9090",
    },
    headers=_headers(owner),
  )
  assert unconfigured_allowlist.status_code == 503


@pytest.mark.asyncio
async def test_prometheus_credentials_are_encrypted_and_never_returned(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test")
  encryption_key = Fernet.generate_key().decode("ascii")
  monkeypatch.setattr(
    settings,
    "PROMETHEUS_CREDENTIAL_ENCRYPTION_KEY",
    SecretStr(encryption_key),
  )
  owner = await _create_user(session_factory, "prometheus-auth-owner")
  project_id = await _create_project(client, owner, "Prometheus auth project")
  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Authenticated Prometheus",
      "source_type": "prometheus",
      "prometheus_url": "https://prometheus.test",
      "prometheus_auth_type": "bearer",
      "prometheus_bearer_token": "do-not-return-this-token",
    },
    headers=_headers(owner),
  )
  source_id = created.json()["id"]
  async with session_factory() as session:
    created_source = await session.get(IncidentSource, uuid.UUID(source_id))
    assert created_source is not None
    original_ciphertext = created_source.prometheus_auth_ciphertext
  partial_update = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={
      "name": "Renamed authenticated source",
      "prometheus_url": "https://prometheus.test/metrics",
    },
    headers=_headers(owner),
  )
  async with session_factory() as session:
    after_partial_update = await session.get(
      IncidentSource,
      uuid.UUID(source_id),
    )
    assert after_partial_update is not None
    assert after_partial_update.prometheus_auth_ciphertext == original_ciphertext
  cleared_credentials = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"prometheus_auth_type": "none"},
    headers=_headers(owner),
  )
  incomplete_auth_switch = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"prometheus_auth_type": "basic"},
    headers=_headers(owner),
  )
  updated = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/prometheus",
    json={
      "prometheus_url": "https://prometheus.test",
      "prometheus_auth_type": "basic",
      "prometheus_username": "prometheus-user",
      "prometheus_password": "do-not-return-this-password",
    },
    headers=_headers(owner),
  )
  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(owner),
  )

  assert created.status_code == 201
  assert created.json()["prometheus_auth_type"] == "bearer"
  assert created.json()["prometheus_auth_configured"] is True
  assert "do-not-return-this-token" not in created.text
  assert partial_update.status_code == 200
  assert partial_update.json()["name"] == "Renamed authenticated source"
  assert partial_update.json()["prometheus_url"] == (
    "https://prometheus.test/metrics"
  )
  assert partial_update.json()["prometheus_auth_configured"] is True
  assert cleared_credentials.status_code == 200
  assert cleared_credentials.json()["prometheus_auth_type"] == "none"
  assert cleared_credentials.json()["prometheus_auth_configured"] is False
  assert incomplete_auth_switch.status_code == 422
  assert updated.status_code == 200
  assert updated.json()["prometheus_auth_type"] == "basic"
  assert updated.json()["prometheus_auth_configured"] is True
  assert "do-not-return-this-password" not in updated.text
  assert "do-not-return-this-token" not in listed.text
  async with session_factory() as session:
    source = await session.get(IncidentSource, uuid.UUID(source_id))
    assert source is not None
    assert source.prometheus_auth_ciphertext is not None
    assert source.prometheus_auth_ciphertext not in {
      "do-not-return-this-token",
      "do-not-return-this-password",
    }
    decrypted = json.loads(
      Fernet(encryption_key.encode("ascii")).decrypt(
        source.prometheus_auth_ciphertext.encode("ascii"),
      ),
    )
  assert decrypted == {
    "username": "prometheus-user",
    "password": "do-not-return-this-password",
  }


@pytest.mark.asyncio
async def test_prometheus_authenticated_source_requires_encryption_key(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test")
  monkeypatch.setattr(settings, "PROMETHEUS_CREDENTIAL_ENCRYPTION_KEY", None)
  owner = await _create_user(session_factory, "prometheus-no-key-owner")
  project_id = await _create_project(client, owner, "Prometheus no key")
  response = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "No encryption key",
      "source_type": "prometheus",
      "prometheus_url": "https://prometheus.test",
      "prometheus_auth_type": "bearer",
      "prometheus_bearer_token": "must-not-be-persisted",
    },
    headers=_headers(owner),
  )
  assert response.status_code == 503
  assert "must-not-be-persisted" not in response.text


@pytest.mark.asyncio
async def test_prometheus_connection_validation_is_owner_only_and_records_status(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "PROMETHEUS_ALLOWED_HOSTS", "prometheus.test")
  encryption_key = Fernet.generate_key().decode("ascii")
  monkeypatch.setattr(
    settings,
    "PROMETHEUS_CREDENTIAL_ENCRYPTION_KEY",
    SecretStr(encryption_key),
  )
  owner = await _create_user(session_factory, "prometheus-validation-owner")
  member = await _create_user(session_factory, "prometheus-validation-member")
  project_id = await _create_project(client, owner, "Prometheus validation project")
  other_project_id = await _create_project(client, owner, "Other Prometheus project")
  await _create_member(session_factory, project_id, member)
  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Prometheus readiness",
      "source_type": "prometheus",
      "prometheus_url": "https://prometheus.test/prefix",
      "prometheus_auth_type": "bearer",
      "prometheus_bearer_token": "do-not-return-this-token",
    },
    headers=_headers(owner),
  )
  source_id = created.json()["id"]
  real_async_client = httpx.AsyncClient
  requests: list[httpx.Request] = []

  def ready_handler(request: httpx.Request) -> httpx.Response:
    requests.append(request)
    return httpx.Response(200, text="Prometheus Server is Ready")

  monkeypatch.setattr(
    prometheus_service.httpx,
    "AsyncClient",
    lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(ready_handler),
      *args,
      **kwargs,
    ),
  )
  validated = await client.post(
    f"/projects/{project_id}/sources/{source_id}/prometheus/validate",
    headers=_headers(owner),
  )
  member_validation = await client.post(
    f"/projects/{project_id}/sources/{source_id}/prometheus/validate",
    headers=_headers(member),
  )
  cross_project_validation = await client.post(
    f"/projects/{other_project_id}/sources/{source_id}/prometheus/validate",
    headers=_headers(owner),
  )

  assert created.status_code == 201
  assert validated.status_code == 200
  assert validated.json()["prometheus_connection_status"] == "connected"
  assert validated.json()["prometheus_last_checked_at"] is not None
  assert "do-not-return-this-token" not in validated.text
  assert requests[0].url.path == "/prefix/-/ready"
  assert requests[0].headers["Authorization"] == (
    "Bearer do-not-return-this-token"
  )
  assert member_validation.status_code == 403
  assert cross_project_validation.status_code == 404

  monkeypatch.setattr(
    prometheus_service.httpx,
    "AsyncClient",
    lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(
        lambda _request: httpx.Response(401, text="secret upstream response"),
      ),
      *args,
      **kwargs,
    ),
  )
  rejected = await client.post(
    f"/projects/{project_id}/sources/{source_id}/prometheus/validate",
    headers=_headers(owner),
  )
  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(owner),
  )
  assert rejected.status_code == 502
  assert "secret upstream response" not in rejected.text
  assert listed.json()[0]["prometheus_connection_status"] == "unavailable"
  assert listed.json()[0]["prometheus_last_checked_at"] is not None

  reset = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/prometheus",
    json={
      "prometheus_url": "https://prometheus.test/prefix",
      "prometheus_auth_type": "none",
    },
    headers=_headers(owner),
  )
  assert reset.status_code == 200
  assert reset.json()["prometheus_connection_status"] == "not_checked"
  assert reset.json()["prometheus_last_checked_at"] is None


@pytest.mark.skipif(
  os.getenv("OPSPILOT_RUN_PROMETHEUS_INTEGRATION") != "1",
  reason="Set OPSPILOT_RUN_PROMETHEUS_INTEGRATION=1 for the live Docker Prometheus test",
)
@pytest.mark.asyncio
async def test_live_prometheus_instant_range_empty_and_invalid_queries(
  source_client,
  monkeypatch,
):
  client, session_factory, fake_redis = source_client
  with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    unavailable_port = listener.getsockname()[1]
  monkeypatch.setattr(
    settings,
    "PROMETHEUS_ALLOWED_HOSTS",
    f"localhost:9091,127.0.0.1:{unavailable_port}",
  )
  monkeypatch.setattr(
    settings,
    "LOKI_ALLOWED_HOSTS",
    "localhost:3100",
  )
  owner = await _create_user(session_factory, "live-prometheus-owner")
  project_id = await _create_project(client, owner, "Live Prometheus project")
  source = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Docker Prometheus",
      "source_type": "prometheus",
      "prometheus_url": "http://localhost:9091",
    },
    headers=_headers(owner),
  )
  assert source.status_code == 201
  source_id = source.json()["id"]
  validated = await client.post(
    f"/projects/{project_id}/sources/{source_id}/prometheus/validate",
    headers=_headers(owner),
  )
  assert validated.status_code == 200
  assert validated.json()["prometheus_connection_status"] == "connected"

  loki_source_response = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Stubbed Loki for failure-isolation test",
      "source_type": "loki",
      "loki_url": "http://localhost:3100",
    },
    headers=_headers(owner),
  )
  assert loki_source_response.status_code == 201, loki_source_response.text
  loki_source_id = loki_source_response.json()["id"]

  incident_response = await client.post(
    f"/projects/{project_id}/incidents",
    json={"incident_type": "manual", "title": "Live metric verification"},
    headers=_headers(owner),
  )
  assert incident_response.status_code == 201
  incident_id = uuid.UUID(incident_response.json()["id"])
  async with session_factory() as session:
    session.add(
      IncidentEvidence(
        incident_id=incident_id,
        evidence_type="grafana_notification",
        original_content={},
        normalized_content={
          "labels": {"service": "api", "environment": "test"},
        },
      ),
    )
    await session.commit()
  context = ToolContext(
    session=session_factory(),
    redis=fake_redis,
    project_id=project_id,
    incident_id=incident_id,
    user=owner,
  )
  registry = create_tool_registry()
  now = datetime.now(UTC)

  try:
    instant = await registry.execute(
      "prometheus.query_instant",
      {"source_id": source_id, "expression": "up"},
      context,
    )
    ranged = await registry.execute(
      "prometheus.query_range",
      {
        "source_id": source_id,
        "expression": "up",
        "start": (now - timedelta(minutes=1)).isoformat(),
        "end": now.isoformat(),
        "step_seconds": 15,
      },
      context,
    )
    empty = await registry.execute(
      "prometheus.query_instant",
      {
        "source_id": source_id,
        "expression": "opspilot_metric_that_does_not_exist",
      },
      context,
    )
    invalid = await registry.execute(
      "prometheus.query_instant",
      {"source_id": source_id, "expression": "up{"},
      context,
    )
    excessive_range = await registry.execute(
      "prometheus.query_range",
      {
        "source_id": source_id,
        "expression": "up",
        "start": (now - timedelta(hours=7)).isoformat(),
        "end": now.isoformat(),
        "step_seconds": 15,
      },
      context,
    )
  finally:
    await context.session.close()

  assert instant.status == "success"
  assert instant.data is not None
  assert instant.data["result_type"] == "vector"
  instant_series = instant.data["results"]
  assert instant_series
  assert any("job" in result["metric"] for result in instant_series)
  assert any(result["value"][1] == "1" for result in instant_series)

  assert ranged.status in {"success", "partial"}
  assert ranged.data is not None
  assert ranged.data["result_type"] == "matrix"
  assert ranged.data["sample_count"] > 0
  assert ranged.data["results"][0]["values"]

  assert empty.status == "empty"
  assert empty.data is not None
  assert empty.data["result_count"] == 0
  assert invalid.status == "error"
  assert invalid.error is not None
  assert invalid.error.code == "invalid_query"
  assert excessive_range.status == "error"
  assert excessive_range.error is not None
  assert excessive_range.error.code == "query_limit_exceeded"

  investigation_url = (
    f"/projects/{project_id}/incidents/{context.incident_id}/investigate"
  )
  investigation_payload = {
    "prometheus": {
      "source_id": source_id,
      "expression": "up",
      "start": (now - timedelta(minutes=1)).isoformat(),
      "end": now.isoformat(),
      "step_seconds": 15,
    },
  }
  investigation = await client.post(
    investigation_url,
    headers=_headers(owner),
    json=investigation_payload,
  )
  assert investigation.status_code == 200, investigation.text
  investigation_result = investigation.json()
  assert investigation_result["status"] in {"success", "partial"}
  assert investigation_result["integrations"]["prometheus"]["status"] in {
    "success",
    "partial",
  }
  persisted = [
    item
    for item in investigation_result["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
  ]
  assert len(persisted) == 1
  assert (
    persisted[0]["normalized_content"]["query"]["expression"] == "up"
  )
  assert persisted[0]["normalized_content"]["retrieved_at"]

  repeated_investigation = await client.post(
    investigation_url,
    headers=_headers(owner),
    json=investigation_payload,
  )
  assert repeated_investigation.status_code == 200
  repeated_evidence = [
    item
    for item in repeated_investigation.json()["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
  ]
  assert len(repeated_evidence) == 1
  assert repeated_evidence[0]["id"] == persisted[0]["id"]
  assert repeated_evidence[0]["normalized_content"]["sample_count"] > 0

  empty_investigation_payload = {
    "prometheus": {
      "source_id": source_id,
      "expression": "opspilot_metric_that_does_not_exist",
      "start": (now - timedelta(minutes=1)).isoformat(),
      "end": now.isoformat(),
      "step_seconds": 15,
    },
  }
  empty_investigation = await client.post(
    investigation_url,
    headers=_headers(owner),
    json=empty_investigation_payload,
  )
  assert empty_investigation.status_code == 200, empty_investigation.text
  empty_result = empty_investigation.json()
  assert empty_result["status"] == "success"
  assert empty_result["integrations"]["prometheus"]["status"] == "empty"
  empty_evidence = [
    item
    for item in empty_result["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
    and item["normalized_content"]["query"]["expression"]
    == "opspilot_metric_that_does_not_exist"
  ]
  assert len(empty_evidence) == 1
  assert empty_evidence[0]["normalized_content"]["status"] == "empty"
  assert empty_evidence[0]["normalized_content"]["result_count"] == 0
  assert empty_evidence[0]["normalized_content"]["sample_count"] == 0
  assert empty_evidence[0]["original_content"]["results"] == []

  unavailable_source = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Prometheus connection-refused test",
      "source_type": "prometheus",
      "prometheus_url": f"http://127.0.0.1:{unavailable_port}",
    },
    headers=_headers(owner),
  )
  assert unavailable_source.status_code == 201, unavailable_source.text
  unavailable_source_id = unavailable_source.json()["id"]

  async def query_stubbed_loki(_connection, query, start, end, _limit):
    return loki_service.LokiQueryResult(
      status="success",
      entries=[
        {
          "timestamp": str(int(end.timestamp() * 1_000_000_000)),
          "line": "stubbed log evidence",
          "labels": {"service": "api", "environment": "test"},
        },
      ],
      query=query,
      query_hash="m3-live-outage-loki-query",
      start=start,
      end=end,
      retrieved_at=datetime.now(UTC),
    )

  monkeypatch.setattr(
    incident_investigation_service,
    "query_loki",
    query_stubbed_loki,
  )
  unavailable_expression = 'up{job="opspilot-missing-job"}'
  unavailable_investigation = await client.post(
    investigation_url,
    headers=_headers(owner),
    json={
      "prometheus": {
        "source_id": unavailable_source_id,
        "expression": unavailable_expression,
      },
      "loki": {
        "source_id": loki_source_id,
        "start": (now - timedelta(minutes=1)).isoformat(),
        "end": now.isoformat(),
        "labels": {"service": "api", "environment": "test"},
        "limit": 10,
      },
    },
  )
  assert unavailable_investigation.status_code == 200, (
    unavailable_investigation.text
  )
  unavailable_result = unavailable_investigation.json()
  assert unavailable_result["status"] == "partial"
  assert (
    unavailable_result["integrations"]["prometheus"]["status"]
    == "unavailable"
  )
  unavailable_detail = unavailable_result["integrations"]["prometheus"]["detail"]
  assert "refused" in unavailable_detail.lower()
  assert (
    unavailable_result["integrations"]["prometheus"]["evidence_id"]
    is None
  )
  assert unavailable_result["integrations"]["loki"]["status"] == "success"
  assert not any(
    item["evidence_type"] == "prometheus_metrics"
    and item["normalized_content"]["query"]["expression"]
    == unavailable_expression
    for item in unavailable_result["evidence"]
  )
  incident_state = await client.get(
    f"/projects/{project_id}/incidents/{incident_id}",
    headers=_headers(owner),
  )
  assert incident_state.status_code == 200
  assert incident_state.json()["status"] == "open"

@pytest.mark.asyncio
async def test_webhook_persists_project_event_and_duplicate_delivery_is_idempotent(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "owner")
  project_id = await _create_project(client, owner, "Payments")
  source = await _create_source(client, project_id, owner)
  credential = source.json()["credential"]
  source_id = source.json()["id"]
  body = {
    "event_id": "alert-2026-01",
    "event_type": "application_error",
    "title": "Checkout requests are failing",
    "description": "Elevated HTTP 500 rate",
    "severity": "critical",
    "labels": {"service": "checkout", "environment": "production"},
    "raw": {"count": 23, "sample": "database timeout"},
  }
  headers = {"Authorization": f"Bearer {credential}"}

  accepted = await client.post(
    f"/webhooks/sources/{source_id}",
    json=body,
    headers=headers,
  )
  repeated = await client.post(
    f"/webhooks/sources/{source_id}",
    json=body,
    headers=headers,
  )

  assert accepted.status_code == 201
  assert accepted.json()["duplicate"] is False
  assert accepted.json()["event"]["project_id"] == str(project_id)
  assert repeated.status_code == 200
  assert repeated.json()["duplicate"] is True
  assert repeated.json()["event"]["id"] == accepted.json()["event"]["id"]

  listed = await client.get(
    f"/projects/{project_id}/events",
    headers=_headers(owner),
  )
  event_id = accepted.json()["event"]["id"]
  detail = await client.get(
    f"/projects/{project_id}/events/{event_id}",
    headers=_headers(owner),
  )
  assert listed.status_code == 200
  assert len(listed.json()) == 1
  assert detail.status_code == 200
  assert detail.json()["original_payload"] == body

  async with session_factory() as session:
    rows = list(
      await session.scalars(
        select(SourceEvent).where(SourceEvent.project_id == project_id),
      ),
    )
  assert len(rows) == 1
  assert rows[0].source_id == uuid.UUID(source_id)
  assert rows[0].environment_id is None


@pytest.mark.asyncio
async def test_webhook_requires_source_credential_and_disable_revokes_access(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "owner")
  project_id = await _create_project(client, owner, "Payments")
  source = await _create_source(client, project_id, owner)
  source_id = source.json()["id"]
  old_credential = source.json()["credential"]
  body = {"title": "Host is unreachable"}

  missing = await client.post(f"/webhooks/sources/{source_id}", json=body)
  invalid = await client.post(
    f"/webhooks/sources/{source_id}",
    json=body,
    headers={"Authorization": "Bearer wrong"},
  )
  assert missing.status_code == 401
  assert invalid.status_code == 401

  rotated = await client.post(
    f"/projects/{project_id}/sources/{source_id}/rotate-credential",
    headers=_headers(owner),
  )
  assert rotated.status_code == 200
  new_credential = rotated.json()["credential"]
  old_token = await client.post(
    f"/webhooks/sources/{source_id}",
    json=body,
    headers={"Authorization": f"Bearer {old_credential}"},
  )
  new_token = await client.post(
    f"/webhooks/sources/{source_id}",
    json=body,
    headers={"Authorization": f"Bearer {new_credential}"},
  )
  assert old_token.status_code == 401
  assert new_token.status_code == 201

  disabled = await client.post(
    f"/projects/{project_id}/sources/{source_id}/disable",
    headers=_headers(owner),
  )
  after_disable = await client.post(
    f"/webhooks/sources/{source_id}",
    json={"title": "Another failure"},
    headers={"Authorization": f"Bearer {new_credential}"},
  )
  assert disabled.status_code == 200
  assert disabled.json()["enabled"] is False
  assert after_disable.status_code == 401

  async with session_factory() as session:
    saved = await session.get(IncidentSource, uuid.UUID(source_id))
  assert saved is not None
  assert saved.enabled is False


@pytest.mark.asyncio
async def test_received_events_are_not_visible_across_project_boundary(source_client):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "owner")
  outsider = await _create_user(session_factory, "outsider")
  project_id = await _create_project(client, owner, "Private project")
  other_project_id = await _create_project(client, outsider, "Other project")
  source = await _create_source(client, project_id, owner)
  event_response = await client.post(
    f"/webhooks/sources/{source.json()['id']}",
    json={"title": "Database unavailable"},
    headers={"Authorization": f"Bearer {source.json()['credential']}"},
  )
  event_id = event_response.json()["event"]["id"]

  listed = await client.get(
    f"/projects/{other_project_id}/events",
    headers=_headers(outsider),
  )
  detail = await client.get(
    f"/projects/{other_project_id}/events/{event_id}",
    headers=_headers(outsider),
  )
  assert listed.status_code == 200
  assert listed.json() == []
  assert detail.status_code == 404


@pytest.mark.asyncio
async def test_source_event_payload_is_bounded_and_rate_limited_per_source(
  source_client,
):
  client, session_factory, fake_redis = source_client
  owner = await _create_user(session_factory, "owner")
  project_id = await _create_project(client, owner, "Payments")
  source = await _create_source(client, project_id, owner)
  source_id = source.json()["id"]
  credential = source.json()["credential"]
  url = f"/webhooks/sources/{source_id}"
  headers = {"Authorization": f"Bearer {credential}"}

  oversized = await client.post(
    url,
    content=b'{"title":"' + b"x" * 1_048_576 + b'"}',
    headers={**headers, "Content-Type": "application/json"},
  )
  assert oversized.status_code == 413

  rate_limit_key = next(iter(fake_redis.counts))
  fake_redis.counts[rate_limit_key] = 120
  limited = await client.post(url, json={"title": "Over limit"}, headers=headers)
  assert limited.status_code == 429
  assert limited.headers["Retry-After"] == "60"


def test_alertmanager_openapi_documents_provider_payload_and_source_auth():
  operation = app.openapi()["paths"][
    "/webhooks/sources/{source_id}/alertmanager"
  ]["post"]
  body_schema = operation["requestBody"]["content"]["application/json"]["schema"]

  assert operation["security"] == [{"SourceCredential": []}]
  assert body_schema["required"] == ["alerts"]
  alert_schema = body_schema["properties"]["alerts"]["items"]
  assert {"startsAt", "fingerprint"} <= set(alert_schema["required"])
  assert {"labels", "annotations"} <= set(alert_schema["properties"])
  assert operation["requestBody"]["content"]["application/json"]["example"][
    "alerts"
  ][0]["fingerprint"] == "a1b2c3d4"


def test_grafana_openapi_documents_default_webhook_and_source_auth():
  operation = app.openapi()["paths"][
    "/webhooks/sources/{source_id}/grafana"
  ]["post"]
  body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
  alert_schema = body_schema["properties"]["alerts"]["items"]

  assert operation["security"] == [{"SourceCredential": []}]
  assert {"type": "integer"} in body_schema["properties"]["orgId"]["anyOf"]
  assert {
    "startsAt",
    "fingerprint",
    "dashboardURL",
    "panelURL",
    "values",
  } <= set(alert_schema["properties"])
  assert operation["requestBody"]["content"]["application/json"]["example"][
    "alerts"
  ][0]["fingerprint"] == "a1b2c3d4"


@pytest.mark.asyncio
async def test_grafana_webhook_lifecycle_is_idempotent_and_preserves_metadata(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "grafana-owner")
  project_id = await _create_project(client, owner, "Grafana project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="grafana",
  )
  source_body = source.json()
  url = f"/webhooks/sources/{source_body['id']}/grafana"
  headers = {"Authorization": f"Bearer {source_body['credential']}"}

  firing = _grafana_payload(_grafana_alert("grafana-fingerprint"))
  firing["alerts"].append(
    _grafana_alert("second-grafana-fingerprint"),
  )
  created = await client.post(url, json=firing, headers=headers)
  repeated = await client.post(url, json=firing, headers=headers)
  incident_id = created.json()["alerts"][0]["incident_id"]
  second_incident_id = created.json()["alerts"][1]["incident_id"]
  resolved_payload = _grafana_payload(
    _grafana_alert(
      "grafana-fingerprint",
      status="resolved",
      ends_at="2026-10-22T08:30:00Z",
    ),
  )
  resolved = await client.post(url, json=resolved_payload, headers=headers)
  unmatched = await client.post(
    url,
    json=_grafana_payload(
      _grafana_alert(
        "unmatched-grafana-fingerprint",
        status="resolved",
        ends_at="2026-10-22T08:30:00Z",
      ),
    ),
    headers=headers,
  )

  assert created.status_code == repeated.status_code == 200
  assert created.json()["created"] == 2
  assert repeated.json()["updated"] == 2
  assert incident_id != second_incident_id
  assert repeated.json()["alerts"][0]["incident_id"] == incident_id
  assert resolved.json()["resolved"] == 1
  assert resolved.json()["alerts"][0]["incident_id"] == incident_id
  assert unmatched.json()["ignored"] == 1

  async with session_factory() as session:
    alerts = list(await session.scalars(select(AlertmanagerAlert)))
    incidents = list(
      await session.scalars(
        select(Incident).where(Incident.source_type == "grafana"),
      ),
    )
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "grafana_notification",
        ),
      ),
    )
  assert len(alerts) == 2
  assert len(incidents) == 2
  assert {incident.id: incident.status for incident in incidents} == {
    uuid.UUID(incident_id): "resolved",
    uuid.UUID(second_incident_id): "open",
  }
  assert len(evidence) == 3
  assert any(
    item.original_content["alert"]["dashboardURL"]
    == "https://grafana.example/d/abc"
    and item.normalized_content["provider_metadata"]["panelURL"]
    == "https://grafana.example/d/abc?viewPanel=1"
    for item in evidence
  )


@pytest.mark.asyncio
async def test_mismapped_monitoring_notification_is_rejected_without_partial_ingest(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "unmapped-notification-owner")
  project_id = await _create_project(client, owner, "Unmapped notification")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  payload = _alertmanager_payload(
    _alertmanager_alert("mapped-alert"),
    _alertmanager_alert(
      "wrong-service-alert",
      labels={"service": "another-project"},
    ),
  )
  response = await client.post(
    f"/webhooks/sources/{source.json()['id']}/alertmanager",
    json=payload,
    headers={"Authorization": f"Bearer {source.json()['credential']}"},
  )

  assert response.status_code == 409
  assert "does not match the project's resource mapping" in response.json()["detail"]
  async with session_factory() as session:
    assert await session.scalar(select(func.count()).select_from(AlertmanagerAlert)) == 0
    assert await session.scalar(
      select(func.count())
      .select_from(Incident)
      .where(Incident.project_id == project_id),
    ) == 0


@pytest.mark.asyncio
async def test_alert_sources_with_same_mapping_remain_isolated_between_projects(
  source_client,
):
  client, session_factory, _redis = source_client
  first_owner = await _create_user(session_factory, "mapped-alert-owner-one")
  second_owner = await _create_user(session_factory, "mapped-alert-owner-two")
  first_project = await _create_project(client, first_owner, "First alert project")
  second_project = await _create_project(client, second_owner, "Second alert project")
  first_source = await _create_source(
    client,
    first_project,
    first_owner,
    source_type="alertmanager",
  )
  second_source = await _create_source(
    client,
    second_project,
    second_owner,
    source_type="alertmanager",
  )
  payload = _alertmanager_payload(_alertmanager_alert("same-labels"))

  first_response = await client.post(
    f"/webhooks/sources/{first_source.json()['id']}/alertmanager",
    json=payload,
    headers={"Authorization": "Bearer " + first_source.json()["credential"]},
  )
  second_response = await client.post(
    f"/webhooks/sources/{second_source.json()['id']}/alertmanager",
    json=payload,
    headers={"Authorization": "Bearer " + second_source.json()["credential"]},
  )

  assert first_response.status_code == second_response.status_code == 200
  assert first_response.json()["alerts"][0]["incident_id"] != (
    second_response.json()["alerts"][0]["incident_id"]
  )
  async with session_factory() as session:
    incidents = list(
      await session.scalars(
        select(Incident).where(Incident.source_type == "alertmanager"),
      ),
    )
  assert {incident.project_id for incident in incidents} == {
    first_project,
    second_project,
  }


@pytest.mark.asyncio
async def test_grafana_firing_automatically_retrieves_matching_loki_logs(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "LOKI_ALLOWED_HOSTS", "loki.test")
  owner = await _create_user(session_factory, "automatic-loki-owner")
  project_id = await _create_project(client, owner, "Automatic Loki project")
  grafana_source = await _create_source(
    client,
    project_id,
    owner,
    name="Automatic Grafana",
    source_type="grafana",
  )
  loki_source = await _create_source(
    client,
    project_id,
    owner,
    name="Automatic Loki",
    source_type="loki",
    resource_mapping={"service_name": "demo-app"},
  )
  configured = await client.patch(
    f"/projects/{project_id}/sources/{loki_source.json()['id']}/loki",
    json={
      "loki_url": "https://loki.test",
      "loki_auth_type": "none",
    },
    headers=_headers(owner),
  )
  assert configured.status_code == 200
  await _mark_resource_mapping_verified(
    session_factory,
    uuid.UUID(loki_source.json()["id"]),
  )

  requests = []
  real_async_client = httpx.AsyncClient

  def handler(request: httpx.Request) -> httpx.Response:
    requests.append(request)
    if request.url.path.endswith("/loki/api/v1/labels"):
      return httpx.Response(
        200,
        json={
          "status": "success",
          "data": ["environment", "job", "service", "service_name", "detected_level"],
        },
      )
    if request.url.path.endswith("/loki/api/v1/label/job/values"):
      return httpx.Response(
        200,
        json={"status": "success", "data": ["prometheus", "opspilot-test"]},
      )
    if request.url.path.endswith("/loki/api/v1/label/service_name/values"):
      return httpx.Response(
        200,
        json={"status": "success", "data": ["demo-app"]},
      )
    if request.url.path.endswith("/loki/api/v1/label/service/values"):
      return httpx.Response(
        200,
        json={"status": "success", "data": ["api"]},
      )
    if request.url.path.endswith("/loki/api/v1/label/environment/values"):
      return httpx.Response(
        200,
        json={"status": "success", "data": ["local"]},
      )
    if request.url.path.endswith("/loki/api/v1/query_range"):
      return httpx.Response(
        200,
        json={
          "status": "success",
          "data": {
            "resultType": "streams",
            "result": [
              {
                "stream": {
                  "job": "opspilot-test",
                  "service_name": "demo-app",
                  "environment": "local",
                  "service": "api",
                },
                "values": [
                  [str(int(datetime.now(UTC).timestamp() * 1_000_000_000)),
                   "ERROR test log"],
                ],
              },
            ],
          },
        },
      )
    raise AssertionError(f"Unexpected Loki API request: {request.url}")

  def mock_async_client(*args, **kwargs):
    kwargs["transport"] = httpx.MockTransport(handler)
    return real_async_client(*args, **kwargs)

  monkeypatch.setattr(loki_service.httpx, "AsyncClient", mock_async_client)
  started_at = datetime.now(UTC) - timedelta(seconds=30)
  alert = _grafana_alert("automatic-loki-fingerprint")
  alert["startsAt"] = started_at.isoformat()
  alert["labels"].update(
    {
      "job": "opspilot-test",
      "service_name": "demo-app",
      "environment": "local",
      "app": "prometheus",
    },
  )
  payload = _grafana_payload(alert)
  webhook_url = f"/webhooks/sources/{grafana_source.json()['id']}/grafana"
  headers = {"Authorization": f"Bearer {grafana_source.json()['credential']}"}

  response = await client.post(webhook_url, json=payload, headers=headers)
  incident_id = response.json()["alerts"][0]["incident_id"]
  repeated = await client.post(webhook_url, json=payload, headers=headers)

  assert response.status_code == repeated.status_code == 200
  automatic_result = response.json()["alerts"][0]["loki_retrieval"][0]
  assert automatic_result["status"] == "success"
  assert automatic_result["entry_count"] == 1
  assert repeated.json()["alerts"][0]["loki_retrieval"][0]["status"] == (
    "already_retrieved"
  )
  query_requests = [
    request
    for request in requests
    if request.url.path.endswith("/loki/api/v1/query_range")
  ]
  assert len(query_requests) == 1
  assert query_requests[0].url.params["query"] == (
    '{environment="local",job="opspilot-test",service="api",service_name="demo-app"}'
  )
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.incident_id == uuid.UUID(incident_id),
          IncidentEvidence.evidence_type == "loki_logs",
        ),
      ),
    )
  assert len(evidence) == 1
  assert evidence[0].original_content["entries"][0]["line"] == "ERROR test log"
  assert evidence[0].original_content["selector_labels"] == {
    "environment": "local",
    "job": "opspilot-test",
    "service": "api",
    "service_name": "demo-app",
  }


async def _create_labeled_test_incident(
  session_factory: async_sessionmaker[AsyncSession],
  project_id: uuid.UUID,
) -> Incident:
  async with session_factory() as session:
    incident = Incident(
      project_id=project_id,
      source_type="grafana",
      incident_type="monitoring_alert",
      title="Loki evidence test",
      severity="high",
      status="open",
    )
    session.add(incident)
    await session.flush()
    session.add(
      IncidentEvidence(
        incident_id=incident.id,
        evidence_type="grafana_notification",
        original_content={},
        normalized_content={
          "labels": {"service": "api", "environment": "test"},
        },
      ),
    )
    await session.commit()
    await session.refresh(incident)
    return incident


@pytest.mark.asyncio
async def test_loki_source_configuration_encrypts_credentials_and_is_owner_only(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "LOKI_ALLOWED_HOSTS", "loki.test")
  encryption_key = Fernet.generate_key().decode("ascii")
  monkeypatch.setattr(
    settings,
    "LOKI_CREDENTIAL_ENCRYPTION_KEY",
    SecretStr(encryption_key),
  )
  owner = await _create_user(session_factory, "loki-owner")
  member = await _create_user(session_factory, "loki-member")
  project_id = await _create_project(client, owner, "Loki project")
  await _create_member(session_factory, project_id, member)

  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Loki",
      "source_type": "loki",
      "loki_url": "https://loki.test",
      "loki_tenant_id": "tenant-a",
      "loki_auth_type": "bearer",
      "loki_bearer_token": "do-not-return-this-token",
      "resource_mapping": {"service_name": "portfolio-api"},
    },
    headers=_headers(owner),
  )
  source_id = created.json()["id"]
  partial_update = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"loki_tenant_id": "tenant-partial"},
    headers=_headers(owner),
  )
  updated = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/loki",
    json={
      "loki_url": "https://loki.test",
      "loki_tenant_id": "tenant-b",
      "loki_auth_type": "basic",
      "loki_username": "loki-user",
      "loki_password": "do-not-return-this-password",
      "enabled": True,
    },
    headers=_headers(owner),
  )
  denied = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/loki",
    json={
      "loki_url": "https://loki.test",
      "loki_auth_type": "none",
    },
    headers=_headers(member),
  )
  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(owner),
  )

  assert created.status_code == 201
  assert partial_update.status_code == 200
  assert partial_update.json()["loki_tenant_id"] == "tenant-partial"
  assert partial_update.json()["loki_auth_configured"] is True
  assert updated.status_code == 200
  assert denied.status_code == 403
  assert updated.json()["loki_tenant_id"] == "tenant-b"
  assert updated.json()["resource_mapping"] == {
    "service_name": "portfolio-api",
  }
  assert updated.json()["loki_auth_configured"] is True
  assert "do-not-return-this-password" not in updated.text
  assert "do-not-return-this-token" not in listed.text
  async with session_factory() as session:
    source = await session.get(IncidentSource, uuid.UUID(source_id))
    assert source is not None
    assert source.loki_auth_ciphertext != "do-not-return-this-password"
    assert source.loki_auth_ciphertext != "do-not-return-this-token"
    auth = loki_service._request_auth(
      loki_service.LokiConnection(
        base_url=source.loki_url,
        tenant_id=source.loki_tenant_id,
        auth_type=source.loki_auth_type,
        auth_ciphertext=source.loki_auth_ciphertext,
      ),
    )
  assert isinstance(auth, httpx.BasicAuth)


@pytest.mark.asyncio
async def test_loki_rejects_non_allowlisted_hosts_and_invalid_auth_settings(
  source_client,
  monkeypatch,
):
  client, _session_factory, _redis = source_client
  monkeypatch.setattr(settings, "LOKI_ALLOWED_HOSTS", "loki.test")
  owner = await _create_user(_session_factory, "loki-validation-owner")
  project_id = await _create_project(client, owner, "Loki validation")

  disallowed = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Wrong host",
      "source_type": "loki",
      "loki_url": "http://127.0.0.1:3100",
    },
    headers=_headers(owner),
  )
  invalid_auth = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Missing token",
      "source_type": "loki",
      "loki_url": "https://loki.test",
      "loki_auth_type": "bearer",
    },
    headers=_headers(owner),
  )

  assert disallowed.status_code == 422
  assert invalid_auth.status_code == 422


@pytest.mark.asyncio
async def test_loki_query_persists_bounded_results_and_deduplicates_evidence(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "LOKI_ALLOWED_HOSTS", "loki.test")
  owner = await _create_user(session_factory, "loki-query-owner")
  outsider = await _create_user(session_factory, "loki-query-outsider")
  project_id = await _create_project(client, owner, "Loki query project")
  source = await _create_source(
    client,
    project_id,
    owner,
    name="Loki query source",
    source_type="loki",
  )
  source_id = source.json()["id"]
  configured = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/loki",
    json={
      "loki_url": "https://loki.test",
      "loki_tenant_id": "tenant-a",
      "loki_auth_type": "none",
    },
    headers=_headers(owner),
  )
  await _mark_resource_mapping_verified(session_factory, uuid.UUID(source_id))
  incident = await _create_labeled_test_incident(session_factory, project_id)
  calls = []
  real_async_client = httpx.AsyncClient

  def handler(request: httpx.Request) -> httpx.Response:
    calls.append(request)
    return httpx.Response(
      200,
      json={
        "status": "success",
        "data": {
          "resultType": "streams",
          "result": [
            {
              "stream": {"service": "api"},
              "values": [["1792663200000000000", "request failed"]],
            },
          ],
        },
      },
    )

  def mock_async_client(*args, **kwargs):
    kwargs["transport"] = httpx.MockTransport(handler)
    return real_async_client(*args, **kwargs)

  monkeypatch.setattr(loki_service.httpx, "AsyncClient", mock_async_client)
  body = {
    "source_id": source_id,
    "start": "2026-10-22T08:00:00Z",
    "end": "2026-10-22T08:05:00Z",
    "labels": {"service": "api"},
    "limit": 25,
  }
  url = f"/projects/{project_id}/incidents/{incident.id}/loki-logs"
  first = await client.post(url, json=body, headers=_headers(owner))
  repeated = await client.post(url, json=body, headers=_headers(owner))
  mismatched_selector = await client.post(
    url,
    json={**body, "labels": {"service": "other"}},
    headers=_headers(owner),
  )
  unauthorized = await client.post(
    url,
    json=body,
    headers=_headers(outsider),
  )

  assert configured.status_code == 200
  assert first.status_code == repeated.status_code == 200
  assert mismatched_selector.status_code == 422
  assert unauthorized.status_code == 404
  assert first.json()["status"] == "success"
  assert first.json()["entry_count"] == 1
  assert repeated.json()["evidence"]["id"] == first.json()["evidence"]["id"]
  assert len(calls) == 2
  assert calls[0].url.params["query"] == '{service="api"}'
  assert calls[0].headers["X-Scope-OrgID"] == "tenant-a"
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "loki_logs",
        ),
      ),
    )
  assert len(evidence) == 1
  assert evidence[0].incident_source_id == uuid.UUID(source_id)
  assert evidence[0].original_content["entries"][0]["line"] == "request failed"


@pytest.mark.asyncio
async def test_loki_empty_result_and_timeout_are_distinguished(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "LOKI_ALLOWED_HOSTS", "loki.test")
  owner = await _create_user(session_factory, "loki-error-owner")
  project_id = await _create_project(client, owner, "Loki error project")
  source = await _create_source(
    client,
    project_id,
    owner,
    name="Loki error source",
    source_type="loki",
  )
  source_id = source.json()["id"]
  await client.patch(
    f"/projects/{project_id}/sources/{source_id}/loki",
    json={"loki_url": "https://loki.test", "loki_auth_type": "none"},
    headers=_headers(owner),
  )
  await _mark_resource_mapping_verified(session_factory, uuid.UUID(source_id))
  incident = await _create_labeled_test_incident(session_factory, project_id)
  real_async_client = httpx.AsyncClient
  empty_client = lambda *args, **kwargs: real_async_client(
    transport=httpx.MockTransport(
      lambda _request: httpx.Response(
        200,
        json={"status": "success", "data": {"resultType": "streams", "result": []}},
      ),
    ),
    *args,
    **kwargs,
  )
  monkeypatch.setattr(loki_service.httpx, "AsyncClient", empty_client)
  request_body = {
    "source_id": source_id,
    "start": "2026-10-22T08:00:00Z",
    "end": "2026-10-22T08:05:00Z",
    "labels": {"service": "api"},
  }
  url = f"/projects/{project_id}/incidents/{incident.id}/loki-logs"
  empty = await client.post(url, json=request_body, headers=_headers(owner))
  assert empty.status_code == 200
  assert empty.json()["status"] == "empty"
  assert empty.json()["entry_count"] == 0

  encryption_key = Fernet.generate_key().decode("ascii")
  monkeypatch.setattr(
    settings,
    "LOKI_CREDENTIAL_ENCRYPTION_KEY",
    SecretStr(encryption_key),
  )
  await client.patch(
    f"/projects/{project_id}/sources/{source_id}/loki",
    json={
      "loki_url": "https://loki.test",
      "loki_auth_type": "bearer",
      "loki_bearer_token": "never-return-or-log-this",
    },
    headers=_headers(owner),
  )
  await _mark_resource_mapping_verified(session_factory, uuid.UUID(source_id))
  authenticated_requests = []
  unauthorized_client = lambda *args, **kwargs: real_async_client(
    transport=httpx.MockTransport(
      lambda request: (
        authenticated_requests.append(request)
        or httpx.Response(401, text="configured token rejected")
      ),
    ),
    *args,
    **kwargs,
  )
  monkeypatch.setattr(
    loki_service.httpx,
    "AsyncClient",
    unauthorized_client,
  )
  upstream_auth_failure = await client.post(
    url,
    json=request_body,
    headers=_headers(owner),
  )
  assert upstream_auth_failure.status_code == 502
  assert "never-return-or-log-this" not in upstream_auth_failure.text
  assert authenticated_requests[0].headers["Authorization"] == (
    "Bearer never-return-or-log-this"
  )

  def raise_timeout(*args, **kwargs):
    raise httpx.ReadTimeout("timeout")

  monkeypatch.setattr(loki_service.httpx, "AsyncClient", raise_timeout)
  timed_out = await client.post(url, json=request_body, headers=_headers(owner))
  assert timed_out.status_code == 504
  assert "timeout" not in timed_out.text.lower()
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "loki_logs",
        ),
      ),
    )
  assert len(evidence) == 1


@pytest.mark.asyncio
async def test_tempo_source_configuration_is_encrypted_and_owner_only(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "TRACE_ALLOWED_HOSTS", "tempo.test")
  encryption_key = Fernet.generate_key().decode("ascii")
  monkeypatch.setattr(
    settings,
    "TRACE_CREDENTIAL_ENCRYPTION_KEY",
    SecretStr(encryption_key),
  )
  owner = await _create_user(session_factory, "tempo-source-owner")
  member = await _create_user(session_factory, "tempo-source-member")
  project_id = await _create_project(client, owner, "Tempo source project")
  await _create_member(session_factory, project_id, member)

  invalid_host = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Untrusted Tempo",
      "source_type": "traces",
      "trace_backend": "tempo",
      "trace_url": "http://127.0.0.1:3200",
    },
    headers=_headers(owner),
  )
  created = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Production Tempo",
      "source_type": "traces",
      "trace_backend": "tempo",
      "trace_url": "https://tempo.test",
      "trace_service_name": "checkout-api",
      "resource_mapping": {"service.name": "checkout-api"},
      "trace_auth_type": "bearer",
      "trace_bearer_token": "do-not-return-this-token",
      "trace_resource_attributes": {"deployment.environment.name": "production"},
    },
    headers=_headers(owner),
  )
  source_id = created.json()["id"]
  invalid_mapping = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"resource_mapping": {"span.http.method": "GET"}},
    headers=_headers(owner),
  )
  mapping_verification = await client.post(
    f"/projects/{project_id}/sources/{source_id}/resource-mapping/verify",
    headers=_headers(owner),
  )
  partial_update = await client.patch(
    f"/projects/{project_id}/sources/{source_id}",
    json={"trace_service_name": "checkout-api-updated"},
    headers=_headers(owner),
  )
  real_async_client = httpx.AsyncClient
  health_requests: list[httpx.Request] = []

  def health_handler(request: httpx.Request) -> httpx.Response:
    health_requests.append(request)
    return httpx.Response(200, json={"version": "2.8.0"})

  monkeypatch.setattr(
    trace_service.httpx,
    "AsyncClient",
    lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(health_handler),
      *args,
      **kwargs,
    ),
  )
  validated = await client.post(
    f"/projects/{project_id}/sources/{source_id}/traces/validate",
    headers=_headers(owner),
  )
  assert partial_update.status_code == 200
  assert partial_update.json()["trace_service_name"] == "checkout-api-updated"
  assert partial_update.json()["trace_auth_configured"] is True
  assert validated.status_code == 200
  assert validated.json()["trace_connection_status"] == "connected"
  assert health_requests[0].headers["Authorization"] == (
    "Bearer do-not-return-this-token"
  )

  monkeypatch.setattr(
    trace_service.httpx,
    "AsyncClient",
    lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(
        lambda _request: httpx.Response(401, text="credential rejected"),
      ),
      *args,
      **kwargs,
    ),
  )
  failed_validation = await client.post(
    f"/projects/{project_id}/sources/{source_id}/traces/validate",
    headers=_headers(owner),
  )
  listed = await client.get(
    f"/projects/{project_id}/sources",
    headers=_headers(owner),
  )
  forbidden_update = await client.patch(
    f"/projects/{project_id}/sources/{source_id}/traces",
    json={
      "trace_url": "https://tempo.test",
      "trace_auth_type": "none",
    },
    headers=_headers(member),
  )

  assert invalid_host.status_code == 422
  assert created.status_code == 201
  assert invalid_mapping.status_code == 200
  assert mapping_verification.status_code == 409
  assert "resource attributes" in mapping_verification.json()["detail"]
  assert created.json()["trace_backend"] == "tempo"
  assert created.json()["trace_auth_configured"] is True
  assert created.json()["trace_connection_status"] == "not_checked"
  assert "do-not-return-this-token" not in created.text
  assert failed_validation.status_code == 502
  assert "credential rejected" not in failed_validation.text
  assert listed.json()[0]["trace_connection_status"] == "unavailable"
  assert forbidden_update.status_code == 403
  async with session_factory() as session:
    source = await session.get(IncidentSource, uuid.UUID(source_id))
  assert source is not None
  assert source.trace_auth_ciphertext is not None
  decrypted = json.loads(
    Fernet(encryption_key.encode("ascii")).decrypt(
      source.trace_auth_ciphertext.encode("ascii"),
    ),
  )
  assert decrypted == {"token": "do-not-return-this-token"}


@pytest.mark.asyncio
async def test_tempo_query_normalizes_and_deduplicates_incident_evidence(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "TRACE_ALLOWED_HOSTS", "tempo.test")
  owner = await _create_user(session_factory, "tempo-query-owner")
  project_id = await _create_project(client, owner, "Tempo query project")
  source = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Tempo",
      "source_type": "traces",
      "trace_backend": "tempo",
      "trace_url": "https://tempo.test",
      "trace_service_name": "checkout-api",
      "resource_mapping": {"service.name": "checkout-api"},
    },
    headers=_headers(owner),
  )
  assert source.status_code == 201
  source_id = source.json()["id"]
  await _mark_resource_mapping_verified(session_factory, uuid.UUID(source_id))
  incident = await _create_labeled_test_incident(session_factory, project_id)
  trace_id = "a" * 32
  calls: list[httpx.Request] = []
  return_empty = False

  def handler(request: httpx.Request) -> httpx.Response:
    nonlocal return_empty
    calls.append(request)
    if request.url.path.endswith("/api/search"):
      if return_empty:
        return httpx.Response(200, json={"traces": []})
      return httpx.Response(
        200,
        json={
          "traces": [
            {
              "traceID": trace_id,
              "startTimeUnixNano": "1000000000",
              "durationMs": 1.0,
              "rootServiceName": "checkout-api",
              "rootTraceName": "GET /checkout",
            },
          ],
        },
      )
    if request.url.path.endswith(f"/api/traces/{trace_id}"):
      return httpx.Response(
        200,
        json={
          "batches": [
            {
              "resource": {
                "attributes": [
                  {
                    "key": "service.name",
                    "value": {"stringValue": "checkout-api"},
                  },
                ],
              },
              "instrumentationLibrarySpans": [
                {
                  "spans": [
                    {
                      "traceId": trace_id,
                      "spanId": "b" * 16,
                      "parentSpanId": "c" * 16,
                      "name": "GET /checkout",
                      "startTimeUnixNano": "1000000000",
                      "endTimeUnixNano": "2000000000",
                      "status": {"code": 2, "message": "database timeout"},
                      "attributes": [
                        {
                          "key": "http.response.status_code",
                          "value": {"intValue": "503"},
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        },
      )
    return httpx.Response(404)

  real_async_client = httpx.AsyncClient

  def mock_async_client(*args, **kwargs):
    kwargs["transport"] = httpx.MockTransport(handler)
    return real_async_client(*args, **kwargs)

  monkeypatch.setattr(trace_service.httpx, "AsyncClient", mock_async_client)
  end = datetime.now(UTC)
  start = end - timedelta(minutes=5)
  body = {
    "source_id": source_id,
    "start": start.isoformat(),
    "end": end.isoformat(),
    "span_status": "error",
    "limit": 5,
  }
  url = f"/projects/{project_id}/incidents/{incident.id}/traces"
  first = await client.post(url, json=body, headers=_headers(owner))
  repeated = await client.post(url, json=body, headers=_headers(owner))

  assert first.status_code == repeated.status_code == 200
  assert first.json()["status"] == "success"
  assert first.json()["trace_count"] == 1
  assert first.json()["span_count"] == 1
  assert first.json()["evidence"]["id"] == repeated.json()["evidence"]["id"]
  trace_evidence = first.json()["evidence"]["original_content"]["traces"][0]
  span = trace_evidence["spans"][0]
  assert trace_evidence["trace_id"] == trace_id
  assert span["service_name"] == "checkout-api"
  assert span["parent_span_id"] == "c" * 16
  assert span["duration_ms"] == 1000
  assert span["status"] == "error"
  assert span["status_message"] == "database timeout"
  assert span["attributes"]["http.response.status_code"] == 503
  assert len(calls) == 4
  assert calls[0].url.params["q"] == (
    '{ status=error && resource.service.name="checkout-api" }'
  )
  assert calls[1].url.path == f"/api/traces/{trace_id}"
  assert all(
    call.headers["accept-encoding"] == "identity"
    for call in calls
  )

  return_empty = True
  empty_start = start - timedelta(minutes=1)
  empty = await client.post(
    url,
    json={
      **body,
      "start": empty_start.isoformat(),
      "end": (end - timedelta(minutes=1)).isoformat(),
    },
    headers=_headers(owner),
  )
  assert empty.status_code == 200
  assert empty.json()["status"] == "empty"
  assert empty.json()["trace_count"] == 0

  by_trace_id = await client.post(
    url,
    json={**body, "trace_id": trace_id, "span_status": None},
    headers=_headers(owner),
  )
  assert by_trace_id.status_code == 200
  assert by_trace_id.json()["status"] == "success"
  assert calls[-1].url.path == f"/api/traces/{trace_id}"


  unbounded = await client.post(
    url,
    json={
      **body,
      "trace_id": None,
      "service_name": None,
      "start": (end - timedelta(hours=8)).isoformat(),
    },
    headers=_headers(owner),
  )
  assert unbounded.status_code == 422
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "trace_spans",
        ),
      ),
    )
    persisted_incident = await session.get(Incident, incident.id)
  assert len(evidence) == 3
  assert persisted_incident is not None
  assert persisted_incident.status == "open"


def test_tempo_normalizes_base64_otlp_trace_and_span_ids():
  trace_id = "23641aceab39a622cb7bb63774a4f5a8"
  span_id = "c158a2ef7c9d60ab"
  parent_span_id = "70df3651e8803dac"
  payload = {
    "resourceSpans": [
      {
        "resource": {
          "attributes": [
            {
              "key": "service.name",
              "value": {"stringValue": "portfolio-api"},
            },
          ],
        },
        "scopeSpans": [
          {
            "spans": [
              {
                "traceId": base64.b64encode(bytes.fromhex(trace_id)).decode(),
                "spanId": base64.b64encode(bytes.fromhex(span_id)).decode(),
                "parentSpanId": base64.b64encode(
                  bytes.fromhex(parent_span_id),
                ).decode(),
                "name": "portfolio.contact.persist",
                "startTimeUnixNano": "1793545070363802018",
                "endTimeUnixNano": "1793545070400000000",
              },
            ],
          },
        ],
      },
    ],
  }

  normalized = trace_service.normalize_tempo_trace(payload, trace_id)

  assert normalized["trace_id"] == trace_id
  assert normalized["spans"] == [
    {
      "trace_id": trace_id,
      "span_id": span_id,
      "parent_span_id": parent_span_id,
      "service_name": "portfolio-api",
      "name": "portfolio.contact.persist",
      "start_time_unix_nano": "1793545070363802018",
      "duration_nanos": "36197982",
      "duration_ms": 36.197982,
      "status": "unset",
      "status_message": None,
      "attributes": {},
      "resource_attributes": {"service.name": "portfolio-api"},
    },
  ]


@pytest.mark.asyncio
async def test_tempo_auth_failure_and_timeout_do_not_create_incidents_or_evidence(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "TRACE_ALLOWED_HOSTS", "tempo.test")
  owner = await _create_user(session_factory, "tempo-failure-owner")
  project_id = await _create_project(client, owner, "Tempo failure project")
  source = await client.post(
    f"/projects/{project_id}/sources",
    json={
      "name": "Unavailable Tempo",
      "source_type": "traces",
      "trace_backend": "tempo",
      "trace_url": "https://tempo.test",
      "trace_service_name": "checkout-api",
      "resource_mapping": {"service.name": "checkout-api"},
    },
    headers=_headers(owner),
  )
  await _mark_resource_mapping_verified(
    session_factory,
    uuid.UUID(source.json()["id"]),
  )
  incident = await _create_labeled_test_incident(session_factory, project_id)
  end = datetime.now(UTC)
  body = {
    "source_id": source.json()["id"],
    "start": (end - timedelta(minutes=5)).isoformat(),
    "end": end.isoformat(),
  }
  real_async_client = httpx.AsyncClient

  def mock_async_client(status_code: int):
    return lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(
        lambda _request: httpx.Response(status_code, text="backend failure"),
      ),
      *args,
      **kwargs,
    )

  monkeypatch.setattr(
    trace_service.httpx,
    "AsyncClient",
    mock_async_client(401),
  )
  url = f"/projects/{project_id}/incidents/{incident.id}/traces"
  unauthorized = await client.post(url, json=body, headers=_headers(owner))

  def raise_timeout(*args, **kwargs):
    raise httpx.ReadTimeout("timeout")

  monkeypatch.setattr(trace_service.httpx, "AsyncClient", raise_timeout)
  timed_out = await client.post(url, json=body, headers=_headers(owner))

  assert unauthorized.status_code == 502
  assert "backend failure" not in unauthorized.text
  assert timed_out.status_code == 504
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "trace_spans",
        ),
      ),
    )
    persisted_incident = await session.get(Incident, incident.id)
  assert evidence == []
  assert persisted_incident is not None
  assert persisted_incident.status == "open"


@pytest.mark.asyncio
async def test_alertmanager_batch_creates_incidents_and_retries_are_idempotent(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "AI_INVESTIGATION_ENABLED", True)
  monkeypatch.setattr(settings, "GEMINI_API_KEY", SecretStr("test-gemini-key"))
  owner = await _create_user(session_factory, "alertmanager-owner")
  project_id = await _create_project(client, owner, "Alertmanager project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  url = f"/webhooks/sources/{source.json()['id']}/alertmanager"
  headers = {"Authorization": f"Bearer {source.json()['credential']}"}
  body = _alertmanager_payload(
    _alertmanager_alert("fingerprint-1"),
    _alertmanager_alert(
      "fingerprint-2",
      name="HighMemory",
      severity="warning",
      summary="Memory usage is high",
    ),
  )

  first = await client.post(url, json=body, headers=headers)
  retry = await client.post(url, json=body, headers=headers)

  assert first.status_code == retry.status_code == 200
  assert first.json()["received"] == 2
  assert first.json()["created"] == 2
  assert all(
    item["loki_retrieval"][0]["status"] == "skipped"
    for item in first.json()["alerts"]
  )
  assert [item["outcome"] for item in retry.json()["alerts"]] == [
    "updated",
    "updated",
  ]
  assert [
    item["incident_id"] for item in retry.json()["alerts"]
  ] == [item["incident_id"] for item in first.json()["alerts"]]

  async with session_factory() as session:
    alerts = list(await session.scalars(select(AlertmanagerAlert)))
    incidents = list(
      await session.scalars(
        select(Incident).where(Incident.source_type == "alertmanager"),
      ),
    )
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "alertmanager_notification",
        ),
      ),
    )
    jobs = list(await session.scalars(select(MonitoringInvestigationJob)))
  assert len(alerts) == 2
  assert len(incidents) == 2
  assert len(evidence) == 2
  assert len(jobs) == 2
  assert {job.status for job in jobs} == {"pending"}
  assert {alert.project_id for alert in alerts} == {project_id}
  async with session_factory() as session:
    for job in jobs:
      saved_job = await session.get(MonitoringInvestigationJob, job.id)
      assert saved_job is not None
      saved_job.available_at = datetime.now(UTC) + timedelta(minutes=5)
    await session.commit()
  assert await _claim_next_job(session_factory) is None
  async with session_factory() as session:
    ready_job = await session.get(MonitoringInvestigationJob, jobs[0].id)
    assert ready_job is not None
    ready_job.available_at = datetime.now(UTC) - timedelta(seconds=1)
    await session.commit()
  claimed = await _claim_next_job(session_factory)
  assert claimed is not None
  job_id, attempt_count = claimed
  assert attempt_count == 1
  await _record_job_failure(
    session_factory,
    job_id,
    attempt_count,
    "temporary_failure",
    False,
  )
  async with session_factory() as session:
    retried_job = await session.get(MonitoringInvestigationJob, job_id)
  assert retried_job is not None
  assert retried_job.status == "retry"
  assert retried_job.last_failure_code == "temporary_failure"


@pytest.mark.asyncio
async def test_alertmanager_repeat_updates_latest_details_without_new_incident(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "repeat-owner")
  project_id = await _create_project(client, owner, "Repeat project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  url = f"/webhooks/sources/{source.json()['id']}/alertmanager"
  headers = {"Authorization": f"Bearer {source.json()['credential']}"}

  created = await client.post(
    url,
    json=_alertmanager_payload(_alertmanager_alert("stable-fingerprint")),
    headers=headers,
  )
  repeated = await client.post(
    url,
    json=_alertmanager_payload(
      _alertmanager_alert(
        "stable-fingerprint",
        severity="warning",
        summary="Updated CPU summary",
        labels={"team": "platform"},
      ),
      group_key="updated-group",
    ),
    headers=headers,
  )

  assert created.json()["created"] == 1
  assert repeated.json()["updated"] == 1
  assert repeated.json()["alerts"][0]["incident_id"] == (
    created.json()["alerts"][0]["incident_id"]
  )
  async with session_factory() as session:
    alert = await session.scalar(select(AlertmanagerAlert))
    incidents = list(
      await session.scalars(
        select(Incident).where(Incident.source_type == "alertmanager"),
      ),
    )
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "alertmanager_notification",
        ),
      ),
    )
  assert alert is not None
  assert alert.severity == "medium"
  assert alert.annotations["summary"] == "Updated CPU summary"
  assert alert.starts_at.isoformat().startswith("2026-10-22T08:00:00")
  assert len(incidents) == 1
  assert incidents[0].severity == "medium"
  assert incidents[0].description == "Production CPU is above threshold"
  assert len(evidence) == 2


@pytest.mark.asyncio
async def test_alertmanager_same_fingerprint_is_scoped_to_each_source(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "source-scope-owner")
  project_id = await _create_project(client, owner, "Source scope")
  sources = [
    await _create_source(
      client,
      project_id,
      owner,
      name=f"Alertmanager {index}",
      source_type="alertmanager",
    )
    for index in range(2)
  ]
  results = []
  for source in sources:
    response = await client.post(
      f"/webhooks/sources/{source.json()['id']}/alertmanager",
      json=_alertmanager_payload(_alertmanager_alert("same-fingerprint")),
      headers={"Authorization": f"Bearer {source.json()['credential']}"},
    )
    results.append(response)

  assert all(response.status_code == 200 for response in results)
  incident_ids = {
    response.json()["alerts"][0]["incident_id"] for response in results
  }
  assert len(incident_ids) == 2
  async with session_factory() as session:
    alerts = list(await session.scalars(select(AlertmanagerAlert)))
  assert len(alerts) == 2
  assert len({alert.source_id for alert in alerts}) == 2


@pytest.mark.asyncio
async def test_alertmanager_resolve_updates_existing_incident_and_is_repeat_safe(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "resolve-owner")
  project_id = await _create_project(client, owner, "Resolve project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  url = f"/webhooks/sources/{source.json()['id']}/alertmanager"
  headers = {"Authorization": f"Bearer {source.json()['credential']}"}
  firing = _alertmanager_payload(_alertmanager_alert("resolve-fingerprint"))
  resolved = _alertmanager_payload(
    _alertmanager_alert(
      "resolve-fingerprint",
      status="resolved",
      ends_at="2026-10-22T08:30:00Z",
    ),
  )

  created = await client.post(url, json=firing, headers=headers)
  incident_id = created.json()["alerts"][0]["incident_id"]
  first_resolve = await client.post(url, json=resolved, headers=headers)
  repeated_resolve = await client.post(url, json=resolved, headers=headers)

  assert first_resolve.json()["resolved"] == 1
  assert first_resolve.json()["alerts"][0]["incident_id"] == incident_id
  assert repeated_resolve.json()["updated"] == 1
  async with session_factory() as session:
    alert = await session.scalar(select(AlertmanagerAlert))
    incident = await session.get(Incident, uuid.UUID(incident_id))
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.evidence_type == "alertmanager_notification",
        ),
      ),
    )
  assert alert is not None and alert.status == "resolved"
  assert alert.starts_at.isoformat().startswith("2026-10-22T08:00:00")
  assert incident is not None and incident.status == "resolved"
  assert incident.resolved_at is not None
  assert len(evidence) == 2


@pytest.mark.asyncio
async def test_alertmanager_unmatched_resolved_alert_is_ignored(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  monkeypatch.setattr(settings, "AI_INVESTIGATION_ENABLED", True)
  monkeypatch.setattr(settings, "GEMINI_API_KEY", SecretStr("test-gemini-key"))
  owner = await _create_user(session_factory, "unmatched-owner")
  project_id = await _create_project(client, owner, "Unmatched project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  response = await client.post(
    f"/webhooks/sources/{source.json()['id']}/alertmanager",
    json=_alertmanager_payload(
      _alertmanager_alert("unknown-fingerprint", status="resolved"),
    ),
    headers={"Authorization": f"Bearer {source.json()['credential']}"},
  )

  assert response.status_code == 200
  assert response.json()["ignored"] == 1
  assert response.json()["alerts"][0]["incident_id"] is None
  async with session_factory() as session:
    assert await session.scalar(select(func.count()).select_from(AlertmanagerAlert)) == 0
    assert await session.scalar(
      select(func.count())
      .select_from(Incident)
      .where(Incident.source_type == "alertmanager"),
    ) == 0
    assert await session.scalar(
      select(func.count()).select_from(MonitoringInvestigationJob),
    ) == 0


@pytest.mark.asyncio
async def test_failed_graph_outcome_marks_monitoring_job_failed(
  source_client,
  monkeypatch,
):
  _client, session_factory, redis = source_client
  monkeypatch.setattr(settings, "AI_INVESTIGATION_ENABLED", True)
  monkeypatch.setattr(settings, "GEMINI_API_KEY", SecretStr("test-gemini-key"))
  owner = await _create_user(session_factory, "worker-terminal-owner")
  project_id = await _create_project(
    _client,
    owner,
    "Worker terminal project",
  )
  source_response = await _create_source(
    _client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  source_id = uuid.UUID(source_response.json()["id"])
  incident = await _create_labeled_test_incident(session_factory, project_id)
  await _mark_resource_mapping_verified(session_factory, source_id)
  async with session_factory() as session:
    job = MonitoringInvestigationJob(
      project_id=project_id,
      source_id=source_id,
      incident_id=incident.id,
    )
    session.add(job)
    await session.commit()
    job_id = job.id

  class FakeClientContext:
    async def __aenter__(self):
      return object()

    async def __aexit__(self, *_args):
      return None

  async def fail_graph(*, session, run, **_kwargs):
    completed = await complete_agent_investigation_run(
      session,
      run.id,
      {"outcome": "failed", "stop_reason": "model_failure"},
    )
    return completed, {"outcome": "failed"}

  monkeypatch.setattr(
    monitoring_investigation_worker,
    "create_gemini_investigation_client",
    FakeClientContext,
  )
  monkeypatch.setattr(
    monitoring_investigation_worker,
    "GeminiInvestigationModel",
    lambda **_kwargs: object(),
  )
  monkeypatch.setattr(
    monitoring_investigation_worker,
    "create_tool_registry",
    lambda **_kwargs: object(),
  )
  monkeypatch.setattr(
    monitoring_investigation_worker,
    "run_agent_investigation",
    fail_graph,
  )

  processed = await monitoring_investigation_worker.process_next_monitoring_investigation_job(
    session_factory,
    redis,
    object(),
  )

  assert processed is True
  async with session_factory() as session:
    saved_job = await session.get(MonitoringInvestigationJob, job_id)
    runs = list(
      await session.scalars(
        select(InvestigationRun).where(
          InvestigationRun.project_id == project_id,
          InvestigationRun.incident_id == incident.id,
        ),
      ),
    )
  assert saved_job is not None
  assert saved_job.status == "failed"
  assert saved_job.last_failure_code == "investigation_graph_terminal_failure"
  assert len(runs) == 1
  assert runs[0].status == "failed"


@pytest.mark.asyncio
async def test_alertmanager_incident_stays_open_until_all_linked_alerts_resolve(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "multi-active-owner")
  project_id = await _create_project(client, owner, "Multi active project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  url = f"/webhooks/sources/{source.json()['id']}/alertmanager"
  headers = {"Authorization": f"Bearer {source.json()['credential']}"}
  created = await client.post(
    url,
    json=_alertmanager_payload(
      _alertmanager_alert("fingerprint-one"),
      _alertmanager_alert("fingerprint-two", name="HighMemory"),
    ),
    headers=headers,
  )
  first_alert, second_alert = created.json()["alerts"]
  async with session_factory() as session:
    second = await session.get(AlertmanagerAlert, uuid.UUID(second_alert["alert_id"]))
    second.incident_id = uuid.UUID(first_alert["incident_id"])
    await session.commit()
  manual_resolve = await client.patch(
    f"/projects/{project_id}/incidents/{first_alert['incident_id']}/status",
    json={"status": "resolved"},
    headers=_headers(owner),
  )
  assert manual_resolve.status_code == 409

  for fingerprint in ("fingerprint-one", "fingerprint-two"):
    response = await client.post(
      url,
      json=_alertmanager_payload(
        _alertmanager_alert(fingerprint, status="resolved"),
      ),
      headers=headers,
    )
    assert response.status_code == 200
    async with session_factory() as session:
      incident = await session.get(Incident, uuid.UUID(first_alert["incident_id"]))
      if fingerprint == "fingerprint-one":
        assert incident.status == "open"
      else:
        assert incident.status == "resolved"


@pytest.mark.asyncio
async def test_alertmanager_auth_payload_validation_and_source_scope(source_client):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "alertmanager-auth-owner")
  outsider = await _create_user(session_factory, "alertmanager-outsider")
  project_id = await _create_project(client, owner, "Authorized project")
  outsider_project_id = await _create_project(client, outsider, "Other project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  source_id = source.json()["id"]
  url = f"/webhooks/sources/{source_id}/alertmanager"
  valid_headers = {"Authorization": f"Bearer {source.json()['credential']}"}

  missing_auth = await client.post(
    url,
    json=_alertmanager_payload(_alertmanager_alert("secure-fingerprint")),
  )
  invalid_auth = await client.post(
    url,
    json=_alertmanager_payload(_alertmanager_alert("secure-fingerprint")),
    headers={"Authorization": "Bearer invalid"},
  )
  invalid_json = await client.post(
    url,
    content=b"{",
    headers={**valid_headers, "Content-Type": "application/json"},
  )
  malformed = await client.post(
    url,
    json={"alerts": [{"status": "firing", "fingerprint": "missing-labels"}]},
    headers=valid_headers,
  )
  accepted = await client.post(
    url,
    json={
      **_alertmanager_payload(
        _alertmanager_alert("secure-fingerprint"),
      ),
      "project_id": str(outsider_project_id),
    },
    headers=valid_headers,
  )
  incident_id = accepted.json()["alerts"][0]["incident_id"]
  cross_project = await client.get(
    f"/projects/{outsider_project_id}/incidents/{incident_id}",
    headers=_headers(outsider),
  )
  assert missing_auth.status_code == invalid_auth.status_code == 401
  assert invalid_json.status_code == 400
  assert malformed.status_code == 422
  assert accepted.status_code == 200
  assert cross_project.status_code == 404

  disabled = await client.post(
    f"/projects/{project_id}/sources/{source_id}/disable",
    headers=_headers(owner),
  )
  after_disable = await client.post(
    url,
    json=_alertmanager_payload(_alertmanager_alert("secure-fingerprint")),
    headers=valid_headers,
  )
  assert disabled.status_code == 200
  assert after_disable.status_code == 401


@pytest.mark.asyncio
async def test_alertmanager_concurrent_repeated_firing_notifications_are_idempotent(
  source_client,
):
  client, session_factory, _redis = source_client
  bind = session_factory.kw["bind"]
  if bind.dialect.name != "postgresql":
    pytest.skip("Row-lock concurrency guarantees require PostgreSQL")
  owner = await _create_user(session_factory, "concurrent-owner")
  project_id = await _create_project(client, owner, "Concurrent project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="alertmanager",
  )
  url = f"/webhooks/sources/{source.json()['id']}/alertmanager"
  headers = {"Authorization": f"Bearer {source.json()['credential']}"}
  body = _alertmanager_payload(
    _alertmanager_alert("concurrent-fingerprint"),
  )

  responses = await asyncio.gather(
    *(client.post(url, json=body, headers=headers) for _ in range(4)),
  )

  assert [response.status_code for response in responses] == [200] * 4
  async with session_factory() as session:
    alerts = list(await session.scalars(select(AlertmanagerAlert)))
    incidents = list(
      await session.scalars(
        select(Incident).where(Incident.source_type == "alertmanager"),
      ),
    )
  assert len(alerts) == 1
  assert len(incidents) == 1


@pytest.mark.asyncio
async def test_docker_source_endpoints_enforce_project_membership(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "docker-owner")
  member = await _create_user(session_factory, "docker-member")
  outsider = await _create_user(session_factory, "docker-outsider")
  project_id = await _create_project(client, owner, "Docker project")
  await _create_member(session_factory, project_id, member)
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="docker",
  )
  source_id = source.json()["id"]
  await _mark_resource_mapping_verified(session_factory, uuid.UUID(source_id))
  monkeypatch.setattr(
    docker_api,
    "validate_docker_connection",
    lambda: _async_result(
      {"status": "connected", "daemon_version": "27.0", "api_version": "1.47"},
    ),
  )
  monkeypatch.setattr(
    docker_api,
    "list_docker_containers",
    lambda _mapping=None: _async_result(
      {"containers": [], "limit": 100, "truncated": False},
    ),
  )

  validate = await client.post(
    f"/projects/{project_id}/sources/{source_id}/docker/validate",
    headers=_headers(member),
  )
  listing = await client.get(
    f"/projects/{project_id}/sources/{source_id}/docker/containers",
    headers=_headers(member),
  )
  forbidden = await client.get(
    f"/projects/{project_id}/sources/{source_id}/docker/containers",
    headers=_headers(outsider),
  )

  assert source.status_code == 201
  assert validate.status_code == 200
  assert validate.json()["status"] == "connected"
  assert listing.status_code == 200
  assert listing.json()["containers"] == []
  assert forbidden.status_code == 404


async def _async_result(result):
  return result


@pytest.mark.asyncio
async def test_docker_investigation_persists_deduplicated_incident_evidence(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "docker-evidence-owner")
  project_id = await _create_project(client, owner, "Docker evidence project")
  source = await _create_source(
    client,
    project_id,
    owner,
    source_type="docker",
  )
  source_id = uuid.UUID(source.json()["id"])
  await _mark_resource_mapping_verified(session_factory, source_id)
  incident = await _create_labeled_test_incident(session_factory, project_id)

  is_available = True

  async def collect(
    source_uuid,
    project_uuid,
    container_id,
    log_tail_lines,
    _resource_mapping=None,
  ):
    evidence = (
      {"container": {"state": {"status": "running"}}}
      if is_available
      else None
    )
    return {
      "status": "success" if is_available else "unavailable",
      "source_id": str(source_uuid),
      "project_id": str(project_uuid),
      "container_id": container_id,
      "collected_at": "2026-01-02T03:04:05+00:00",
      "query_criteria": {
        "container_id": container_id,
        "log_tail_lines": log_tail_lines,
        "event_lookback_seconds": 300,
      },
      "query_time_range": {
        "start": "2026-01-02T02:59:05+00:00",
        "end": "2026-01-02T03:04:05+00:00",
      },
      "evidence": evidence,
      "unavailable": [] if is_available else ["daemon"],
      "errors": [] if is_available else [
        {"component": "daemon", "detail": "Docker daemon is unavailable"},
      ],
      "findings": [],
    }

  monkeypatch.setattr(docker_api, "collect_docker_investigation", collect)
  body = {
    "source_id": str(source_id),
    "incident_id": str(incident.id),
    "container_id": "a" * 64,
    "log_tail_lines": 25,
  }
  url = f"/projects/{project_id}/docker/investigations"
  first = await client.post(url, json=body, headers=_headers(owner))
  second = await client.post(url, json=body, headers=_headers(owner))
  is_available = False
  unavailable = await client.post(url, json=body, headers=_headers(owner))

  assert first.status_code == second.status_code == 200
  assert first.json()["incident_evidence_id"] == second.json()["incident_evidence_id"]
  assert unavailable.status_code == 200
  assert unavailable.json()["status"] == "unavailable"
  assert unavailable.json()["incident_evidence_id"] == first.json()["incident_evidence_id"]
  assert first.json()["query_criteria"]["log_tail_lines"] == 25
  async with session_factory() as session:
    evidence = list(
      await session.scalars(
        select(IncidentEvidence).where(
          IncidentEvidence.incident_id == incident.id,
          IncidentEvidence.evidence_type == "docker_investigation",
        ),
      ),
    )
  assert len(evidence) == 1
  assert evidence[0].incident_source_id == source_id
  assert evidence[0].normalized_content["retrieval_status"] == "unavailable"
  assert evidence[0].normalized_content["evidence_provenance"]["source_type"] == "docker"
  assert evidence[0].normalized_content["query_time_range"]["start"].startswith(
    "2026-01-02T02:59:05",
  )


@pytest.mark.asyncio
async def test_combined_incident_investigation_collects_all_available_evidence(
  source_client,
  monkeypatch,
):
  from app.core.exceptions import GitHubIntegrationError
  from app.services.loki_service import LokiQueryResult
  from app.services.trace_service import TraceQueryResult

  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "combined-investigation-owner")
  project_id = await _create_project(
    client,
    owner,
    "Combined investigation project",
  )
  incident = await _create_labeled_test_incident(session_factory, project_id)
  trace_source_id = uuid.uuid4()
  loki_source_id = uuid.uuid4()
  docker_source_id = uuid.uuid4()
  github_event_id = uuid.uuid4()
  github_repository_id = 7654321
  async with session_factory() as session:
    session.add_all(
      [
        IncidentSource(
          id=trace_source_id,
          project_id=project_id,
          name="Combined Tempo",
          source_type="traces",
          trace_backend="tempo",
          trace_url="http://tempo.test:3200",
          trace_auth_type="none",
          trace_service_name="checkout-api",
          trace_resource_attributes={},
          resource_mapping={"service.name": "checkout-api"},
          resource_mapping_status="verified",
          resource_mapping_verified_at=datetime.now(UTC),
          credential_hash="a" * 64,
        ),
        IncidentSource(
          id=loki_source_id,
          project_id=project_id,
          name="Combined Loki",
          source_type="loki",
          loki_url="http://loki.test:3100",
          loki_auth_type="none",
          resource_mapping={"service": "api"},
          resource_mapping_status="verified",
          resource_mapping_verified_at=datetime.now(UTC),
          credential_hash="b" * 64,
        ),
        IncidentSource(
          id=docker_source_id,
          project_id=project_id,
          name="Combined Docker",
          source_type="docker",
          resource_mapping={"service": "api"},
          resource_mapping_status="verified",
          resource_mapping_verified_at=datetime.now(UTC),
          credential_hash="c" * 64,
        ),
      ],
    )
    installation = GitHubInstallation(
      project_id=project_id,
      installation_id=98765,
      account_login="example",
      status="active",
    )
    session.add(installation)
    await session.flush()
    repository = GitHubRepository(
      project_id=project_id,
      installation_id=installation.id,
      github_repo_id=github_repository_id,
      full_name="example/checkout",
      owner="example",
      html_url="https://github.com/example/checkout",
      status="active",
    )
    session.add(repository)
    await session.flush()
    session.add(
      GitHubWebhookEvent(
        id=github_event_id,
        project_id=project_id,
        github_repository_id=repository.id,
        delivery_id="combined-failed-workflow",
        event_name="workflow_run",
        action="completed",
        payload={
          "workflow_run": {
            "id": 321,
            "head_sha": "d" * 40,
            "conclusion": "failure",
          },
        },
      ),
    )
    alert_evidence = await session.scalar(
      select(IncidentEvidence).where(
        IncidentEvidence.incident_id == incident.id,
        IncidentEvidence.evidence_type == "grafana_notification",
      ),
    )
    assert alert_evidence is not None
    alert_evidence.original_content = {
      "alert": {
        "labels": {"service": "api", "environment": "test"},
        "generatorURL": "https://prometheus.example/graph",
      },
    }
    await session.commit()

  start = datetime.now(UTC) - timedelta(minutes=5)
  end = datetime.now(UTC)
  trace_id = "1" * 32
  github_available = True

  async def query_traces(_connection, query):
    return TraceQueryResult(
      status="success",
      traces=[
        {
          "trace_id": trace_id,
          "spans": [{"span_id": "2" * 16, "service_name": "checkout-api"}],
        },
      ],
      query={"trace_id": query.trace_id, "service_name": query.service_name},
      query_hash="trace-combined-query",
      start=query.start,
      end=query.end,
      retrieved_at=datetime.now(UTC),
    )

  async def query_logs(_connection, query, query_start, query_end, _limit):
    assert query == '{environment="test",service="api"}'
    return LokiQueryResult(
      status="success",
      entries=[{"timestamp": query_end.isoformat(), "line": "request failed"}],
      query=query,
      query_hash="loki-combined-query",
      start=query_start,
      end=query_end,
      retrieved_at=datetime.now(UTC),
    )

  async def collect_docker(
    source_id,
    requested_project_id,
    container_id,
    log_tail_lines,
    _resource_mapping=None,
  ):
    assert source_id == docker_source_id
    assert requested_project_id == project_id
    assert container_id == "e" * 64
    assert log_tail_lines == 50
    return {
      "status": "success",
      "source_id": str(source_id),
      "project_id": str(requested_project_id),
      "container_id": container_id,
      "collected_at": datetime.now(UTC).isoformat(),
      "query_criteria": {"container_id": container_id},
      "query_time_range": {
        "start": start.isoformat(),
        "end": end.isoformat(),
      },
      "evidence": {"container": {"state": {"status": "exited", "exit_code": 1}}},
      "unavailable": [],
      "errors": [],
      "findings": [{"code": "container_nonzero_exit"}],
    }

  async def github_context(
    _session,
    requested_project_id,
    requested_repository_id,
    requested_event_id,
    _user,
  ):
    if not github_available:
      raise GitHubIntegrationError(503, "Mock GitHub outage")
    assert requested_project_id == project_id
    assert requested_repository_id == github_repository_id
    assert requested_event_id == github_event_id
    return {
      "event_id": str(github_event_id),
      "repository": "example/checkout",
      "workflow_run": {"id": 321, "conclusion": "failure"},
      "jobs": [{"name": "tests", "conclusion": "failure"}],
      "commit": {"sha": "d" * 40},
      "code_files": [],
      "code_files_unavailable": [],
      "code_files_truncated": False,
      "commit_history": [],
      "logs": "test assertion failed",
      "logs_available": True,
      "logs_truncated": False,
    }

  monkeypatch.setattr(trace_service, "query_tempo", query_traces)
  monkeypatch.setattr(
    incident_investigation_service,
    "query_loki",
    query_logs,
  )
  monkeypatch.setattr(
    incident_investigation_service,
    "collect_docker_investigation",
    collect_docker,
  )
  monkeypatch.setattr(
    incident_investigation_service.github_project_service,
    "get_workflow_event_investigation",
    github_context,
  )

  investigation_request = {
    "traces": {
      "source_id": str(trace_source_id),
      "trace_id": trace_id,
      "start": start.isoformat(),
      "end": end.isoformat(),
    },
    "loki": {
      "source_id": str(loki_source_id),
      "start": start.isoformat(),
      "end": end.isoformat(),
      "labels": {"service": "api", "environment": "test"},
    },
    "docker": {
      "source_id": str(docker_source_id),
      "container_id": "e" * 64,
      "log_tail_lines": 50,
    },
    "github": {
      "repository_id": github_repository_id,
      "event_id": str(github_event_id),
    },
  }
  investigation_url = (
    f"/projects/{project_id}/incidents/{incident.id}/investigate"
  )
  response = await client.post(
    investigation_url,
    headers=_headers(owner),
    json=investigation_request,
  )

  assert response.status_code == 200, response.text
  result = response.json()
  assert result["integrations"]["loki"]["status"] == "success", (
    result["integrations"]["loki"]
  )
  assert {
    name: result["integrations"][name]["status"]
    for name in ("traces", "loki", "docker", "github")
  } == {
    "traces": "success",
    "loki": "success",
    "docker": "success",
    "github": "success",
  }
  assert result["status"] == "success"
  assert result["integrations"]["grafana"]["status"] == "included"
  assert result["integrations"]["prometheus"]["status"] == "not_requested"
  assert result["integrations"]["prometheus"]["detail"].startswith(
    "No Prometheus query was requested",
  )
  evidence_types = {item["evidence_type"] for item in result["evidence"]}
  assert {
    "grafana_notification",
    "trace_spans",
    "loki_logs",
    "docker_investigation",
    "github_context",
  } <= evidence_types
  grafana_evidence = next(
    item
    for item in result["evidence"]
    if item["evidence_type"] == "grafana_notification"
  )
  assert (
    grafana_evidence["original_content"]["alert"]["generatorURL"]
    == "https://prometheus.example/graph"
  )
  assert result["integrations"]["github"]["evidence_id"] in {
    item["id"]
    for item in result["evidence"]
    if item["evidence_type"] == "github_context"
  }

  github_available = False
  partial_response = await client.post(
    investigation_url,
    headers=_headers(owner),
    json=investigation_request,
  )
  assert partial_response.status_code == 200
  partial_result = partial_response.json()
  assert partial_result["status"] == "partial"
  assert partial_result["integrations"]["github"]["status"] == "unavailable"
  assert partial_result["integrations"]["traces"]["status"] == "success"
  assert partial_result["integrations"]["loki"]["status"] == "success"
  assert partial_result["integrations"]["docker"]["status"] == "success"

  github_available = True
  repeated = await client.post(
    investigation_url,
    headers=_headers(owner),
    json={
      "github": {
        "repository_id": github_repository_id,
        "event_id": str(github_event_id),
      },
    },
  )
  assert repeated.status_code == 200
  github_evidence = [
    item
    for item in repeated.json()["evidence"]
    if item["evidence_type"] == "github_context"
  ]
  assert len(github_evidence) == 1


@pytest.mark.asyncio
async def test_combined_investigation_distinguishes_unconfigured_from_unrequested(
  source_client,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "unconfigured-source-owner")
  project_id = await _create_project(
    client,
    owner,
    "Unconfigured source project",
  )
  incident = await _create_labeled_test_incident(session_factory, project_id)
  now = datetime.now(UTC)

  response = await client.post(
    f"/projects/{project_id}/incidents/{incident.id}/investigate",
    headers=_headers(owner),
    json={
      "loki": {
        "source_id": str(uuid.uuid4()),
        "start": (now - timedelta(minutes=1)).isoformat(),
        "end": now.isoformat(),
        "labels": {"environment": "test"},
      },
    },
  )

  assert response.status_code == 200, response.text
  body = response.json()
  assert body["integrations"]["prometheus"]["status"] == "not_requested"
  assert body["integrations"]["loki"]["status"] == "not_configured"
  assert body["integrations"]["loki"]["evidence_id"] is None
  assert body["status"] == "unavailable"
  assert not any(
    evidence["evidence_type"] == "loki_logs"
    for evidence in body["evidence"]
  )


@pytest.mark.asyncio
async def test_combined_prometheus_investigation_persists_partial_evidence(
  source_client,
  monkeypatch,
):
  client, session_factory, _redis = source_client
  owner = await _create_user(session_factory, "prometheus-evidence-owner")
  project_id = await _create_project(
    client,
    owner,
    "Prometheus evidence project",
  )
  incident = await _create_labeled_test_incident(session_factory, project_id)
  source_id = uuid.uuid4()
  async with session_factory() as session:
    session.add(
      IncidentSource(
        id=source_id,
        project_id=project_id,
        name="Prometheus test",
        source_type="prometheus",
        prometheus_url="http://prometheus.test:9090",
        prometheus_auth_type="none",
        resource_mapping={"job": "postgres"},
        resource_mapping_status="verified",
        resource_mapping_verified_at=datetime.now(UTC),
        credential_hash="p" * 64,
      ),
    )
    await session.commit()

  start = datetime.now(UTC) - timedelta(minutes=5)
  end = datetime.now(UTC)
  query_result = PrometheusQueryResult(
    status="partial",
    query_type="range",
    expression="pg_up",
    start=start,
    end=end,
    step_seconds=15,
    timeout_seconds=10,
    series_limit=100,
    result_type="matrix",
    results=[
      {
        "metric": {"instance": "postgres-exporter:9187", "job": "postgres"},
        "values": [[end.timestamp(), "1"]],
      },
    ],
    result_count=1,
    sample_count=1,
    warnings=["Prometheus returned a partial response"],
    partial=True,
  )
  queries = []

  async def query_prometheus(connection, request):
    assert connection.base_url == "http://prometheus.test:9090"
    assert request.expression == "pg_up"
    queries.append(request)
    if isinstance(request, PrometheusInstantQueryRequest):
      assert request.evaluation_time is not None
      return PrometheusQueryResult(
        status="success",
        query_type="instant",
        expression=request.expression,
        evaluation_time=request.evaluation_time,
        timeout_seconds=10,
        series_limit=100,
        result_type="vector",
        results=[
          {
            "metric": {"instance": "postgres-exporter:9187", "job": "postgres"},
            "value": [request.evaluation_time.timestamp(), "1"],
          },
        ],
        result_count=1,
        sample_count=1,
      )
    return query_result

  monkeypatch.setattr(
    incident_investigation_service,
    "query_prometheus",
    query_prometheus,
  )
  url = (
    f"/projects/{project_id}/incidents/{incident.id}/investigate"
  )
  payload = {
    "prometheus": {
      "source_id": str(source_id),
      "expression": "pg_up",
      "start": start.isoformat(),
      "end": end.isoformat(),
      "step_seconds": 15,
    },
  }
  response = await client.post(url, headers=_headers(owner), json=payload)

  assert response.status_code == 200, response.text
  body = response.json()
  assert body["status"] == "partial"
  assert body["integrations"]["prometheus"]["status"] == "partial"
  evidence_id = body["integrations"]["prometheus"]["evidence_id"]
  evidence = next(
    item for item in body["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
  )
  assert evidence["id"] == evidence_id
  assert evidence["original_content"]["expression"] == "pg_up"
  assert evidence["original_content"]["results"][0]["metric"]["job"] == "postgres"
  normalized = evidence["normalized_content"]
  assert normalized["query"]["expression"] == "pg_up"
  assert normalized["query"]["time_range"]["start"] == start.isoformat()
  assert normalized["result_count"] == 1
  assert normalized["partial"] is True
  assert normalized["warnings"] == ["Prometheus returned a partial response"]
  assert normalized["source_endpoint"] == "http://prometheus.test:9090"
  assert normalized["retrieved_at"]
  assert len(normalized["query_hash"]) == 64

  repeated = await client.post(url, headers=_headers(owner), json=payload)
  assert repeated.status_code == 200, repeated.text
  repeated_evidence = [
    item
    for item in repeated.json()["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
  ]
  assert len(repeated_evidence) == 1
  assert repeated_evidence[0]["id"] == evidence_id
  assert len(queries) == 2

  other_project_id = await _create_project(
    client,
    owner,
    "Foreign Prometheus project",
  )
  foreign_source_id = uuid.uuid4()
  async with session_factory() as session:
    session.add(
      IncidentSource(
        id=foreign_source_id,
        project_id=other_project_id,
        name="Foreign Prometheus",
        source_type="prometheus",
        prometheus_url="http://foreign-prometheus.test:9090",
        prometheus_auth_type="none",
        credential_hash="f" * 64,
      ),
    )
    await session.commit()
  cross_project = await client.post(
    url,
    headers=_headers(owner),
    json={
      "prometheus": {
        **payload["prometheus"],
        "source_id": str(foreign_source_id),
      },
    },
  )
  assert cross_project.status_code == 200
  assert (
    cross_project.json()["integrations"]["prometheus"]["status"]
    == "not_configured"
  )
  assert len(queries) == 2

  instant = await client.post(
    url,
    headers=_headers(owner),
    json={
      "prometheus": {
        "source_id": str(source_id),
        "expression": "pg_up",
      },
    },
  )
  assert instant.status_code == 200, instant.text
  instant_body = instant.json()
  assert instant_body["integrations"]["prometheus"]["status"] == "success"
  instant_evidence = next(
    item
    for item in instant_body["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
    and item["normalized_content"]["query"]["query_type"] == "instant"
  )
  assert instant_evidence["normalized_content"]["query"]["evaluation_time"]
  assert len(queries) == 3

  async def unavailable_query(_connection, _request):
    raise PrometheusIntegrationError(
      502,
      "Prometheus query timed out",
      code="query_timeout",
    )

  monkeypatch.setattr(
    incident_investigation_service,
    "query_prometheus",
    unavailable_query,
  )
  unavailable = await client.post(url, headers=_headers(owner), json=payload)
  assert unavailable.status_code == 200, unavailable.text
  assert unavailable.json()["integrations"]["prometheus"]["status"] == "unavailable"
  assert len([
    item
    for item in unavailable.json()["evidence"]
    if item["evidence_type"] == "prometheus_metrics"
  ]) == 2
