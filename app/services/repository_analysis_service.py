from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
  GitHubNotFoundError,
  PermissionDeniedError,
  ProjectNotFoundError,
)
from app.db.github import GitHubInstallation, GitHubRepository
from app.db.repository_analysis_job import RepositoryAnalysisJob
from app.db.user import User
from app.services.project_service import get_accessible_project


async def enqueue_repository_analysis(
  session: AsyncSession,
  project_id: uuid.UUID,
  repository_id: int,
  user: User,
) -> tuple[RepositoryAnalysisJob, bool]:
  _project, role = await get_accessible_project(session, project_id, user)
  if role != "owner":
    raise PermissionDeniedError("Only project owners can analyze repositories")

  repository = await session.scalar(
    select(GitHubRepository)
    .where(
      GitHubRepository.project_id == project_id,
      GitHubRepository.github_repo_id == repository_id,
      GitHubRepository.status == "active",
    )
    .with_for_update(),
  )
  if repository is None:
    raise GitHubNotFoundError("Connected GitHub repository not found")
  installation = await session.get(GitHubInstallation, repository.installation_id)
  if installation is None or installation.status != "active":
    raise GitHubNotFoundError("GitHub installation is disconnected")

  active_job = await session.scalar(
    select(RepositoryAnalysisJob)
    .where(
      RepositoryAnalysisJob.project_id == project_id,
      RepositoryAnalysisJob.github_repository_id == repository.id,
      RepositoryAnalysisJob.status.in_(("pending", "processing", "retry")),
    )
    .order_by(RepositoryAnalysisJob.created_at.desc())
    .limit(1),
  )
  if active_job is not None:
    return active_job, False

  job = RepositoryAnalysisJob(
    project_id=project_id,
    github_repository_id=repository.id,
    requested_by_user_id=user.id,
    status="pending",
    progress={"stage": "queued", "percent": 0},
    attempt_count=0,
  )
  session.add(job)
  await session.commit()
  await session.refresh(job)
  return job, True


async def get_repository_analysis_job(
  session: AsyncSession,
  project_id: uuid.UUID,
  repository_id: int,
  job_id: uuid.UUID,
  user: User,
) -> RepositoryAnalysisJob:
  await get_accessible_project(session, project_id, user)
  job = await session.scalar(
    select(RepositoryAnalysisJob)
    .join(
      GitHubRepository,
      GitHubRepository.id == RepositoryAnalysisJob.github_repository_id,
    )
    .where(
      RepositoryAnalysisJob.id == job_id,
      RepositoryAnalysisJob.project_id == project_id,
      GitHubRepository.project_id == project_id,
      GitHubRepository.github_repo_id == repository_id,
    ),
  )
  if job is None:
    raise GitHubNotFoundError("Repository analysis job not found")
  return job


async def get_latest_repository_analysis(
  session: AsyncSession,
  project_id: uuid.UUID,
  repository_id: int,
  user: User,
) -> RepositoryAnalysisJob:
  await get_accessible_project(session, project_id, user)
  job = await session.scalar(
    select(RepositoryAnalysisJob)
    .join(
      GitHubRepository,
      GitHubRepository.id == RepositoryAnalysisJob.github_repository_id,
    )
    .where(
      RepositoryAnalysisJob.project_id == project_id,
      GitHubRepository.project_id == project_id,
      GitHubRepository.github_repo_id == repository_id,
      RepositoryAnalysisJob.status == "completed",
    )
    .order_by(RepositoryAnalysisJob.completed_at.desc())
    .limit(1),
  )
  if job is None:
    raise GitHubNotFoundError("No completed repository analysis is available")
  return job


async def list_repository_analysis_jobs(
  session: AsyncSession,
  project_id: uuid.UUID,
  repository_id: int,
  user: User,
  *,
  page: int,
  per_page: int,
) -> list[RepositoryAnalysisJob]:
  await get_accessible_project(session, project_id, user)
  result = await session.scalars(
    select(RepositoryAnalysisJob)
    .join(
      GitHubRepository,
      GitHubRepository.id == RepositoryAnalysisJob.github_repository_id,
    )
    .where(
      RepositoryAnalysisJob.project_id == project_id,
      GitHubRepository.project_id == project_id,
      GitHubRepository.github_repo_id == repository_id,
    )
    .order_by(RepositoryAnalysisJob.created_at.desc(), RepositoryAnalysisJob.id)
    .offset((page - 1) * per_page)
    .limit(per_page),
  )
  return list(result)


__all__ = [
  "enqueue_repository_analysis",
  "get_latest_repository_analysis",
  "get_repository_analysis_job",
  "list_repository_analysis_jobs",
]
