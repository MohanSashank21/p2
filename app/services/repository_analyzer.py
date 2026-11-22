from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from pathlib import PurePosixPath
from typing import Any

from app.services.integration_registry import CONNECTOR_REGISTRY

MAX_ANALYZED_FILES = 40
MAX_TOTAL_FILE_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024

_BLOCKED_PARTS = {
  ".git",
  "secrets",
  "credentials",
  "private",
  "certs",
  "certificates",
}
_MANIFEST_NAMES = {
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "pyproject.toml",
  "pipfile",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "go.mod",
  "cargo.toml",
  "gemfile",
  "composer.json",
}
_CONFIG_NAMES = {
  "dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
  "prometheus.yml",
  "prometheus.yaml",
  "otel-collector.yaml",
  "otel-collector.yml",
  "loki.yaml",
  "tempo.yaml",
  "logging.yaml",
  "logging.yml",
  "logback.xml",
  "log4j2.xml",
  "applicationinsights.json",
}
_OBSERVABILITY_TERMS = {
  "metrics": ("prometheus", "opentelemetry", "opentelemetry-prometheus"),
  "logs": ("loki", "opentelemetry-logging", "structlog", "winston", "pino"),
  "traces": ("opentelemetry", "jaeger", "zipkin", "tempo"),
  "health_checks": ("healthcheck", "/health", "/healthz", "/readyz"),
}
_FRAMEWORK_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
  ("FastAPI", ("fastapi",)),
  ("Django", ("django",)),
  ("Flask", ("flask",)),
  ("Express", ("express",)),
  ("NestJS", ("@nestjs/core",)),
  ("Next.js", ("next",)),
  ("Spring Boot", ("spring-boot",)),
  ("Gin", ("github.com/gin-gonic/gin",)),
  ("Axum", ("axum",)),
  ("Actix Web", ("actix-web",)),
)
_LANGUAGE_NAMES = {
  ".py": "Python",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".mjs": "JavaScript",
  ".cjs": "JavaScript",
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".java": "Java",
  ".kt": "Kotlin",
  ".kts": "Kotlin",
  ".go": "Go",
  ".rs": "Rust",
  ".rb": "Ruby",
  ".php": "PHP",
  ".cs": "C#",
  ".swift": "Swift",
  ".sh": "Shell",
  ".bash": "Shell",
}


def _safe_repository_path(path: str) -> bool:
  normalized = path.replace("\\", "/")
  parts = PurePosixPath(normalized).parts
  if not normalized or normalized.startswith("/") or any(
    part in {"", ".", ".."} for part in parts
  ):
    return False
  lower_path = normalized.lower()
  lower_parts = {part.lower() for part in parts}
  if any(
    part == ".env"
    or part.startswith(".env.")
    or part.endswith((".pem", ".key", ".p12", ".pfx"))
    for part in lower_parts
  ):
    return False
  if lower_parts & _BLOCKED_PARTS or (
    ".github" in lower_parts and "secrets" in lower_parts
  ):
    return False
  return True


def _is_candidate(path: str) -> bool:
  if not _safe_repository_path(path):
    return False
  name = PurePosixPath(path).name.lower()
  lower_path = path.lower()
  if name in _MANIFEST_NAMES or name in _CONFIG_NAMES:
    return True
  if name.startswith("dockerfile"):
    return True
  if lower_path.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
    return True
  if name.endswith((".tf", ".tfvars.example")):
    return True
  if name.endswith((".yaml", ".yml")) and any(
    part in {"k8s", "kubernetes", "helm", "deploy", "deployment", "observability"}
    for part in PurePosixPath(path).parts[:-1]
  ):
    return True
  return False


def select_analysis_files(tree: list[dict[str, Any]]) -> list[dict[str, Any]]:
  files = [
    item
    for item in tree
    if item.get("type") == "blob"
    and isinstance(item.get("path"), str)
    and _is_candidate(item["path"])
    and isinstance(item.get("size"), int)
    and 0 <= item["size"] <= MAX_FILE_BYTES
  ]
  files.sort(key=lambda item: (item["path"].lower(), item["path"]))
  selected: list[dict[str, Any]] = []
  total = 0
  for item in files:
    if len(selected) >= MAX_ANALYZED_FILES:
      break
    if total + item["size"] > MAX_TOTAL_FILE_BYTES:
      continue
    selected.append(item)
    total += item["size"]
  return selected


def _manifest_text(name: str, content: str) -> str:
  lower_name = name.lower()
  if lower_name == "package.json":
    try:
      parsed = json.loads(content)
    except (ValueError, TypeError):
      return ""
    if not isinstance(parsed, dict):
      return ""
    dependencies: list[str] = []
    for field in ("dependencies", "devDependencies", "peerDependencies"):
      values = parsed.get(field)
      if isinstance(values, dict):
        dependencies.extend(key for key in values if isinstance(key, str))
    return "\n".join(dependencies)
  if lower_name == "pyproject.toml":
    try:
      parsed = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, ValueError):
      return ""
    project = parsed.get("project", {})
    dependencies = project.get("dependencies", []) if isinstance(project, dict) else []
    optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
    values = [value for value in dependencies if isinstance(value, str)]
    if isinstance(optional, dict):
      values.extend(
        value
        for group in optional.values()
        if isinstance(group, list)
        for value in group
        if isinstance(value, str)
      )
    return "\n".join(values)
  return content


def _contains_any(content: str, needles: tuple[str, ...]) -> bool:
  lowered = content.lower()
  return any(needle.lower() in lowered for needle in needles)


def build_architecture_profile(
  *,
  repository: dict[str, Any],
  commit_sha: str,
  tree: list[dict[str, Any]],
  files: list[dict[str, Any]],
  unavailable_files: list[str],
  tree_truncated: bool,
) -> dict[str, Any]:
  file_counts: Counter[str] = Counter()
  top_level = sorted(
    {
      PurePosixPath(item["path"]).parts[0]
      for item in tree
      if isinstance(item.get("path"), str) and PurePosixPath(item["path"]).parts
    },
  )[:50]
  for item in tree:
    path = item.get("path")
    if not isinstance(path, str) or not _safe_repository_path(path):
      continue
    suffix = PurePosixPath(path).suffix.lower()
    language = _LANGUAGE_NAMES.get(suffix)
    if language:
      file_counts[language] += 1
  languages = [
    {"name": name, "file_count": count}
    for name, count in file_counts.most_common(10)
  ]

  files_by_path = {
    item["path"]: item["content"]
    for item in files
    if isinstance(item.get("path"), str)
    and isinstance(item.get("content"), str)
    and _safe_repository_path(item["path"])
  }
  evidence = [
    {
      "id": f"repo-file:{path}",
      "kind": "repository_file",
      "path": path,
      "sha": next(
        (
          item.get("sha")
          for item in files
          if item.get("path") == path and isinstance(item.get("sha"), str)
        ),
        None,
      ),
    }
    for path in sorted(files_by_path)
  ]
  frameworks: set[str] = set()
  combined_dependencies = "\n".join(
    _manifest_text(PurePosixPath(path).name, content)
    for path, content in files_by_path.items()
    if PurePosixPath(path).name.lower() in _MANIFEST_NAMES
  ).lower()
  for framework, signatures in _FRAMEWORK_SIGNATURES:
    if _contains_any(combined_dependencies, signatures):
      frameworks.add(framework)

  databases = [
    name
    for name, needles in (
      ("PostgreSQL", ("postgresql", "psycopg", "pg")),
      ("MySQL", ("mysql", "pymysql")),
      ("SQLite", ("sqlite",)),
      ("MongoDB", ("mongodb", "pymongo", "mongoose")),
      ("Redis", ("redis",)),
    )
    if _contains_any(combined_dependencies, needles)
  ]
  queues = [
    name
    for name, needles in (
      ("Celery", ("celery",)),
      ("RabbitMQ", ("pika", "amqplib", "rabbitmq")),
      ("Kafka", ("kafka",)),
    )
    if _contains_any(combined_dependencies, needles)
  ]

  configuration_paths = sorted(files_by_path)
  infra = {
    "docker": any(PurePosixPath(path).name.lower().startswith("dockerfile") for path in configuration_paths),
    "compose": any(
      PurePosixPath(path).name.lower() in {
        "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
      }
      for path in configuration_paths
    ),
    "kubernetes": any(
      any(part in {"k8s", "kubernetes"} for part in PurePosixPath(path).parts[:-1])
      for path in configuration_paths
    ),
    "terraform": any(PurePosixPath(path).suffix.lower() == ".tf" for path in configuration_paths),
    "helm": any("helm" in PurePosixPath(path).parts[:-1] for path in configuration_paths),
  }
  ci_files = [
    path for path in configuration_paths
    if path.lower().startswith(".github/workflows/")
  ]
  observability = {}
  for capability, terms in _OBSERVABILITY_TERMS.items():
    relevant_paths = [
      path for path, content in files_by_path.items()
      if _contains_any(content, terms)
      or (
        capability == "metrics"
        and "prometheus" in PurePosixPath(path).name.lower()
      )
    ]
    observability[capability] = {
      "status": "configured_in_repository" if relevant_paths else "not_detected",
      "evidence_paths": sorted(relevant_paths),
      "runtime_verified": False,
    }
  recommendations: list[dict[str, Any]] = []
  capability_for_observability = {
    "metrics": "prometheus",
    "logs": "loki",
    "traces": "tempo",
  }
  for capability, connector_name in capability_for_observability.items():
    assessment = observability[capability]
    if assessment["status"] == "configured_in_repository":
      continue
    connector = CONNECTOR_REGISTRY[connector_name]
    recommendations.append({
      "category": "supported",
      "integration": connector_name,
      "connector_id": connector["connector_id"],
      "capabilities": list(connector["capabilities"]),
      "priority": "high" if capability in {"metrics", "logs"} else "medium",
      "reason": (
        f"No {capability} configuration was detected in the analyzed repository files. "
        "This is a repository-only assessment, not proof that the capability is absent at runtime."
      ),
      "evidence_paths": [],
      "connection_status": "unknown",
      "verification_status": "not_checked",
    })

  if ci_files:
    connector = CONNECTOR_REGISTRY["github"]
    recommendations.append({
      "category": "supported",
      "integration": "github",
      "connector_id": connector["connector_id"],
      "capabilities": list(connector["capabilities"]),
      "priority": "medium",
      "reason": "GitHub Actions workflow files were detected and P2 has a GitHub App connector.",
      "evidence_paths": ci_files[:10],
      "connection_status": "connected",
      "verification_status": "repository_access_verified_by_analysis",
    })

  relevant_sources = [
    {
      "integration": name,
      "connector_id": connector["connector_id"],
      "capabilities": list(connector["capabilities"]),
      "evidence_types": list(connector["evidence_types"]),
      "configurable": connector["configurable"],
      "verification": connector["verification"],
      "limitations": list(connector["limitations"]),
    }
    for name, connector in CONNECTOR_REGISTRY.items()
  ]
  return {
    "schema_version": "1.0",
    "analysis_kind": "deterministic_repository_scan",
    "repository": {
      "id": repository.get("id"),
      "full_name": repository.get("full_name"),
      "html_url": repository.get("html_url"),
      "default_branch": repository.get("default_branch"),
      "commit_sha": commit_sha,
      "archived": repository.get("archived"),
      "visibility": repository.get("visibility"),
    },
    "analysis": {
      "status": "partial" if tree_truncated or unavailable_files else "complete",
      "tree_truncated": tree_truncated,
      "files_considered": len(tree),
      "configuration_files_analyzed": len(files_by_path),
      "unavailable_files": sorted(unavailable_files)[:MAX_ANALYZED_FILES],
      "limitations": [
        "Static repository analysis only; repository code was not executed.",
        "A repository configuration does not prove a service is deployed or operational.",
        "No runtime monitoring provider data was queried during this analysis.",
      ],
    },
    "architecture": {
      "languages": languages,
      "frameworks": sorted(frameworks),
      "top_level_paths": top_level,
      "databases": databases,
      "queues_and_workers": queues,
      "infrastructure": infra,
      "ci_cd": {
        "providers": ["GitHub Actions"] if ci_files else [],
        "workflow_paths": ci_files[:50],
      },
    },
    "observability": observability,
    "connector_registry": relevant_sources,
    "custom_integration_recommendations": [],
    "minimum_useful_integration_set": [
      "prometheus",
      "github",
    ],
    "recommendations": recommendations,
    "unknowns": [
      "Runtime deployment topology and active service instances.",
      "Whether detected or undetected observability tools are configured outside this repository.",
      "Whether runtime telemetry contains data for this project.",
    ],
    "evidence": evidence,
    "assessment": {
      "facts": [
        {
          "claim": f"{len(languages)} file-extension groups were found in the repository tree.",
          "evidence_ids": [],
          "classification": "detected",
        },
        {
          "claim": f"{len(files_by_path)} bounded configuration or manifest files were inspected.",
          "evidence_ids": [item["id"] for item in evidence],
          "classification": "detected",
        },
      ],
      "inferences": [
        {
          "claim": f"{framework} appears in the dependency manifests.",
          "evidence_ids": [
            item["id"]
            for item in evidence
            if PurePosixPath(item["path"]).name.lower() in _MANIFEST_NAMES
          ],
          "classification": "inferred",
          "confidence": "medium",
        }
        for framework in sorted(frameworks)
      ],
    },
  }
