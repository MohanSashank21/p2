from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from app.services import resource_mapping_service


@pytest.mark.asyncio
async def test_prometheus_discovery_deduplicates_provider_label_names(monkeypatch):
  source = SimpleNamespace(
    source_type="prometheus",
    prometheus_url="http://prometheus.test:9090",
    prometheus_auth_type="none",
    prometheus_auth_ciphertext=None,
  )
  requests: list[httpx.Request] = []
  real_async_client = httpx.AsyncClient

  def handler(request: httpx.Request) -> httpx.Response:
    requests.append(request)
    return httpx.Response(
      200,
      json={"status": "success", "data": ["service", "job", "service"]},
    )

  monkeypatch.setattr(
    resource_mapping_service,
    "validate_prometheus_url",
    lambda _url: None,
  )
  monkeypatch.setattr(
    resource_mapping_service,
    "prometheus_request_auth",
    lambda _connection: ({}, None),
  )
  monkeypatch.setattr(
    resource_mapping_service.httpx,
    "AsyncClient",
    lambda *args, **kwargs: real_async_client(
      transport=httpx.MockTransport(handler),
      *args,
      **kwargs,
    ),
  )

  labels = await resource_mapping_service._discover_prometheus_labels(source)

  assert labels == ["job", "service"]
  assert requests[0].url.path == "/api/v1/labels"


@pytest.mark.asyncio
async def test_loki_discovery_uses_recent_label_metadata(monkeypatch):
  source = SimpleNamespace(
    source_type="loki",
    loki_url="https://loki.test",
    loki_tenant_id="tenant-a",
    loki_auth_type="none",
    loki_auth_ciphertext=None,
  )
  get_json = AsyncMock(
    return_value={"status": "success", "data": ["service", "namespace"]},
  )
  monkeypatch.setattr(
    resource_mapping_service,
    "validate_loki_url",
    lambda _url: None,
  )
  monkeypatch.setattr(
    resource_mapping_service,
    "loki_request_headers",
    lambda _connection: ({"X-Scope-OrgID": "tenant-a"}, None),
  )
  monkeypatch.setattr(resource_mapping_service, "_get_loki_json", get_json)

  labels = await resource_mapping_service._discover_loki_labels(source)

  assert labels == ["namespace", "service"]
  args = get_json.await_args
  assert args is not None
  assert args.args[1] == "https://loki.test/loki/api/v1/labels"
  assert args.args[2]["start"] < args.args[2]["end"]
  assert args.args[3]["X-Scope-OrgID"] == "tenant-a"


@pytest.mark.asyncio
async def test_tempo_discovery_uses_tag_names_only(monkeypatch):
  source = SimpleNamespace(
    source_type="traces",
    trace_url="https://tempo.test",
    trace_tenant_id="tenant-a",
    trace_auth_type="none",
    trace_auth_ciphertext=None,
  )
  get_json = AsyncMock(
    return_value={"tagNames": ["service.name", "deployment.environment.name"]},
  )
  monkeypatch.setattr(
    resource_mapping_service,
    "validate_tempo_url",
    lambda _url: None,
  )
  monkeypatch.setattr(resource_mapping_service, "_get_tempo_json", get_json)

  attributes = await resource_mapping_service._discover_tempo_attributes(source)

  assert attributes == ["deployment.environment.name", "service.name"]
  assert get_json.await_args is not None
  assert get_json.await_args.args[1] == "/api/v2/search/tags"
  assert get_json.await_args.kwargs["params"] == {"limit": "200"}


def test_docker_discovery_bounds_container_scan_and_returns_label_names(
  monkeypatch,
):
  containers = [
    SimpleNamespace(
      attrs={
        "Config": {
          "Labels": {
            "com.example.service": "api",
            "deployment": "production",
          },
        },
      },
    ),
    SimpleNamespace(
      attrs={"Config": {"Labels": {"com.example.service": "worker"}}},
    ),
  ]
  list_call: dict = {}

  class FakeDockerClient:
    containers = SimpleNamespace(
      list=lambda **kwargs: list_call.update(kwargs) or containers,
    )

    def ping(self):
      return None

    def close(self):
      return None

  monkeypatch.setattr(
    resource_mapping_service,
    "create_docker_client",
    FakeDockerClient,
  )

  labels = resource_mapping_service._discover_docker_labels_sync()

  assert labels == ["com.example.service", "deployment"]
  assert list_call == {
    "all": True,
    "limit": resource_mapping_service.MAX_DOCKER_CONTAINERS + 1,
  }
