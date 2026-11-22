from __future__ import annotations

import asyncio
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.exceptions import GitHubIntegrationError
from app.db.github import GitHubInstallation, GitHubRepository
from app.db.repository_analysis_job import RepositoryAnalysisJob
from app.services import github_service
from app.services.repository_analyzer import (
  MAX_ANALYZED_FILES,
  build_architecture_profile,
  select_analysis_files,
)

logger = logging.getLogger(__name__)
_POLL_INTERVAL_SECONDS = 1
_LEASE_SECONDS = 900
_MAX_ATTEMPTS = 5
_MAX_RETRY_DELAY_SECONDS = 300
_MAX_TREE_ENTRIES = 100_000
_SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40,64}$")


class PermanentRepositoryAnalysisError(ValueError):
  pass

async def _claim_next_job(
  session_factory: async_sessionmaker[AsyncSession],
) -> tuple[uuid.UUID, int] | None:
  now = datetime.now(UTC)
  async with session_factory() as session:
    job = await session.scalar(
      select(RepositoryAnalysisJob)
      .where(
        or_(
          and_(
            RepositoryAnalysisJob.status == "pending",
            or_(
              RepositoryAnalysisJob.available_at.is_(None),
              RepositoryAnalysisJob.available_at <= now,
            ),
          ),
          and_(
            RepositoryAnalysisJob.status == "retry",
            RepositoryAnalysisJob.available_at <= now,
          ),
          and_(
            RepositoryAnalysisJob.status == "processing",
            RepositoryAnalysisJob.lease_expires_at <= now,
          ),
        ),
      )
      .order_by(RepositoryAnalysisJob.created_at, RepositoryAnalysisJob.id)
      .limit(1)
      .with_for_update(skip_locked=True),
    )
    if job is None:
      return None
    if job.attempt_count >= _MAX_ATTEMPTS:
      job.status = "failed"
      job.available_at = None
      job.lease_expires_at = None
      job.failure_code = "attempt_limit"
      job.failure_detail = "Repository analysis exceeded its retry limit."
      await session.commit()
      return None
    job.status = "processing"
    job.attempt_count += 1
    job.available_at = None
    job.lease_expires_at = now + timedelta(seconds=_LEASE_SECONDS)
    job.started_at = job.started_at or now
    job.failure_code = None
    job.failure_detail = None
    claimed = (job.id, job.attempt_count)
    await session.commit()
  return claimed


async def _set_progress(
  session_factory: async_sessionmaker[AsyncSession],
  job_id: uuid.UUID,
  stage: str,
  percent: int,
  detail: str,
) -> None:
  async with session_factory() as session:
    job = await session.scalar(
      select(RepositoryAnalysisJob)
      .where(
        RepositoryAnalysisJob.id == job_id,
        RepositoryAnalysisJob.status == "processing",
      )
      .with_for_update(),
    )
    if job is None:
      return
    job.progress = {"stage": stage, "percent": percent, "detail": detail}
    await session.commit()


async def _record_failure(
  session_factory: async_sessionmaker[AsyncSession],
  job_id: uuid.UUID,
  attempt_count: int,
  failure_code: str,
  failure_detail: str,
  *,
  permanent: bool,
) -> None:
  now = datetime.now(UTC)
  async with session_factory() as session:
    job = await session.scalar(
      select(RepositoryAnalysisJob)
      .where(RepositoryAnalysisJob.id == job_id)
      .with_for_update(),
    )
    if job is None or job.status != "processing":
      return
    if permanent or attempt_count >= _MAX_ATTEMPTS:
      job.status = "failed"
      job.available_at = None
    else:
      retry_seconds = min(
        5 * (2 ** max(0, attempt_count - 1)),
        _MAX_RETRY_DELAY_SECONDS,
      )
      job.status = "retry"
      job.available_at = now + timedelta(seconds=retry_seconds)
    job.lease_expires_at = None
    job.failure_code = failure_code[:64]
    job.failure_detail = failure_detail[:500]
    job.progress = {
      "stage": "failed" if job.status == "failed" else "retry_scheduled",
      "percent": 0,
    }
    await session.commit()


async def _load_repository_credentials(
  session_factory: async_sessionmaker[AsyncSession],
  job_id: uuid.UUID,
) -> tuple[uuid.UUID, uuid.UUID, int, int] | None:
  async with session_factory() as session:
    job = await session.scalar(
      select(RepositoryAnalysisJob)
      .where(
        RepositoryAnalysisJob.id == job_id,
        RepositoryAnalysisJob.status == "processing",
      ),
    )
    if job is None:
      return None
    repository = await session.scalar(
      select(GitHubRepository).where(
        GitHubRepository.id == job.github_repository_id,
        GitHubRepository.project_id == job.project_id,
        GitHubRepository.status == "active",
      ),
    )
    if repository is None:
      raise PermanentRepositoryAnalysisError("repository_disconnected")
    installation = await session.scalar(
      select(GitHubInstallation).where(
        GitHubInstallation.id == repository.installation_id,
        GitHubInstallation.project_id == job.project_id,
        GitHubInstallation.status == "active",
      ),
    )
    if installation is None:
      raise PermanentRepositoryAnalysisError("installation_disconnected")
    return (
      job.project_id,
      repository.id,
      repository.github_repo_id,
      installation.installation_id,
    )


async def _fetch_analysis_file(
  token: str,
  full_name: str,
  commit_sha: str,
  item: dict,
) -> dict | None:
  try:
    result = await github_service.get_file(
      token,
      full_name,
      item["path"],
      commit_sha,
    )
  except GitHubIntegrationError as error:
    if error.status_code in {404, 413, 415}:
      return None
    raise
  if result.get("path") != item["path"]:
    raise GitHubIntegrationError(502, "GitHub returned a mismatched repository path")
  return result


async def _analyze_job(
  session_factory: async_sessionmaker[AsyncSession],
  job_id: uuid.UUID,
) -> None:
  identity = await _load_repository_credentials(session_factory, job_id)
  if identity is None:
    return
  project_id, repository_db_id, github_repository_id, installation_id = identity

  await _set_progress(
    session_factory,
    job_id,
    "verifying_repository_access",
    10,
    "Checking the connected GitHub installation and repository.",
  )
  token = await github_service.create_installation_token(installation_id)
  repository = await github_service.get_repository_by_id(
    token,
    github_repository_id,
  )
  if repository.get("id") != github_repository_id:
    raise PermanentRepositoryAnalysisError("repository_identity_mismatch")
  full_name = repository.get("full_name")
  branch = repository.get("default_branch")
  if not isinstance(full_name, str) or not full_name.strip():
    raise PermanentRepositoryAnalysisError("repository_metadata_invalid")
  if not isinstance(branch, str) or not branch.strip():
    raise PermanentRepositoryAnalysisError("default_branch_unavailable")

  commit_result = await github_service.get_commit(token, full_name, branch)
  commit_sha = commit_result.get("sha")
  if not isinstance(commit_sha, str) or _SHA_PATTERN.fullmatch(commit_sha) is None:
    raise PermanentRepositoryAnalysisError("commit_identity_invalid")
  await _set_progress(
    session_factory,
    job_id,
    "retrieving_repository_tree",
    20,
    "Retrieving the repository tree at the current default-branch commit.",
  )
  tree_result = await github_service.get_tree(token, full_name, commit_sha)
  tree = tree_result.get("tree")
  if not isinstance(tree, list) or not all(isinstance(item, dict) for item in tree):
    raise GitHubIntegrationError(502, "GitHub returned an invalid repository tree")
  if len(tree) > _MAX_TREE_ENTRIES:
    raise PermanentRepositoryAnalysisError("repository_tree_too_large")
  tree_truncated = tree_result.get("truncated") is True
  if tree_result.get("truncated") not in {True, False, None}:
    raise GitHubIntegrationError(502, "GitHub returned invalid tree truncation metadata")

  candidates = select_analysis_files(tree)
  await _set_progress(
    session_factory,
    job_id,
    "analyzing_configuration",
    40,
    f"Inspecting up to {MAX_ANALYZED_FILES} allowlisted manifests and configuration files.",
  )
  semaphore = asyncio.Semaphore(4)

  async def fetch(item: dict) -> tuple[dict, dict | None]:
    async with semaphore:
      return item, await _fetch_analysis_file(
        token,
        full_name,
        commit_sha,
        item,
      )

  results = await asyncio.gather(*(fetch(item) for item in candidates))
  files = [result for _item, result in results if result is not None]
  unavailable = [
    item["path"]
    for item, result in results
    if result is None
  ]
  profile = build_architecture_profile(
    repository=repository,
    commit_sha=commit_sha,
    tree=tree,
    files=files,
    unavailable_files=unavailable,
    tree_truncated=tree_truncated,
  )
  await _set_progress(
    session_factory,
    job_id,
    "persisting_profile",
    90,
    "Saving the evidence-linked repository architecture profile.",
  )
  async with session_factory() as session:
    job = await session.scalar(
      select(RepositoryAnalysisJob)
      .where(
        RepositoryAnalysisJob.id == job_id,
        RepositoryAnalysisJob.project_id == project_id,
        RepositoryAnalysisJob.github_repository_id == repository_db_id,
        RepositoryAnalysisJob.status == "processing",
      )
      .with_for_update(),
    )
    if job is None:
      return
    current_repository = await session.scalar(
      select(GitHubRepository).where(
        GitHubRepository.id == repository_db_id,
        GitHubRepository.project_id == project_id,
        GitHubRepository.status == "active",
      ),
    )
    if current_repository is None:
      raise PermanentRepositoryAnalysisError("repository_disconnected")
    job.analyzed_commit_sha = commit_sha
    job.profile = profile
    job.status = "completed"
    job.progress = {"stage": "completed", "percent": 100}
    job.failure_code = None
    job.failure_detail = None
    job.available_at = None
    job.lease_expires_at = None
    job.completed_at = datetime.now(UTC)
    await session.commit()


async def process_next_repository_analysis_job(
  session_factory: async_sessionmaker[AsyncSession],
) -> bool:
  claimed = await _claim_next_job(session_factory)
  if claimed is None:
    return False
  job_id, attempt_count = claimed
  try:
    await _analyze_job(session_factory, job_id)
  except PermanentRepositoryAnalysisError as error:
    code = str(error)[:64]
    await _record_failure(
      session_factory,
      job_id,
      attempt_count,
      code,
      "Repository analysis could not complete because the repository state or metadata is invalid.",
      permanent=True,
    )
    logger.warning(
      "Repository analysis cannot be retried (job_id=%s, failure_code=%s)",
      job_id,
      code,
    )
  except GitHubIntegrationError as error:
    permanent = error.status_code in {400, 401, 403, 404, 413, 415}
    failure_code = f"github_http_{error.status_code}"
    await _record_failure(
      session_factory,
      job_id,
      attempt_count,
      failure_code,
      error.detail,
      permanent=permanent,
    )
    logger.warning(
      "GitHub repository analysis request failed (job_id=%s, status=%s)",
      job_id,
      error.status_code,
    )
  except asyncio.CancelledError:
    raise
  except Exception as error:
    await _record_failure(
      session_factory,
      job_id,
      attempt_count,
      "analysis_error",
      "Repository analysis failed unexpectedly; retry is scheduled when allowed.",
      permanent=False,
    )
    logger.error(
      "Repository analysis failed (job_id=%s, category=%s)",
      job_id,
      type(error).__name__,
    )
  return True


async def run_repository_analysis_worker(
  session_factory: async_sessionmaker[AsyncSession],
) -> None:
  while True:
    try:
      did_work = await process_next_repository_analysis_job(session_factory)
    except asyncio.CancelledError:
      raise
    except Exception as error:
      logger.error(
        "Repository analysis worker iteration failed (category=%s)",
        type(error).__name__,
      )
      await asyncio.sleep(_POLL_INTERVAL_SECONDS)
      continue
    if not did_work:
      await asyncio.sleep(_POLL_INTERVAL_SECONDS)
