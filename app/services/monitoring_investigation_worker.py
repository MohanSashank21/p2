from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta

from langgraph.checkpoint.base import BaseCheckpointSaver
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode
from redis.asyncio import Redis
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.db.incident import Incident
from app.db.incident_source import IncidentSource
from app.db.investigation_run import InvestigationRun
from app.db.monitoring_investigation_job import MonitoringInvestigationJob
from app.db.project_membership import ProjectMembership
from app.db.user import User
from app.services.gemini_investigation_model import (
  GeminiInvestigationModel,
  create_gemini_investigation_client,
)
from app.services.investigation_graph import InvestigationBudget
from app.services.investigation_graph_runtime import run_agent_investigation
from app.services.investigation_run_service import (
  RUN_TIMEOUT_SECONDS,
  reserve_agent_investigation_run,
)
from app.tools.registry import create_tool_registry

logger = logging.getLogger(__name__)
_POLL_INTERVAL_SECONDS = 1
_LEASE_SECONDS = RUN_TIMEOUT_SECONDS + 60
_MAX_ATTEMPTS = 5
_MAX_RETRY_DELAY_SECONDS = 300
_tracer = trace.get_tracer(__name__)
_BUDGET = InvestigationBudget(
  max_cycles=3,
  max_model_calls=3,
  max_model_tokens=20_000,
  max_tool_calls=2,
  max_output_tokens_per_call=2048,
)


class PermanentMonitoringJobError(ValueError):
  pass


async def _claim_next_job(
  session_factory: async_sessionmaker[AsyncSession],
) -> tuple[uuid.UUID, int] | None:
  now = datetime.now(UTC)
  async with session_factory() as session:
    job = await session.scalar(
      select(MonitoringInvestigationJob)
      .where(
        or_(
          and_(
            MonitoringInvestigationJob.status == "pending",
            or_(
              MonitoringInvestigationJob.available_at.is_(None),
              MonitoringInvestigationJob.available_at <= now,
            ),
          ),
          and_(
            MonitoringInvestigationJob.status == "retry",
            MonitoringInvestigationJob.available_at <= now,
          ),
          and_(
            MonitoringInvestigationJob.status == "processing",
            MonitoringInvestigationJob.lease_expires_at <= now,
          ),
        ),
      )
      .order_by(MonitoringInvestigationJob.created_at, MonitoringInvestigationJob.id)
      .limit(1)
      .with_for_update(skip_locked=True),
    )
    if job is None:
      return None
    if job.attempt_count >= _MAX_ATTEMPTS:
      job.status = "failed"
      job.available_at = None
      job.lease_expires_at = None
      job.last_failure_code = "attempt_limit"
      await session.commit()
      return None
    job.status = "processing"
    job.attempt_count += 1
    job.available_at = None
    job.lease_expires_at = now + timedelta(seconds=_LEASE_SECONDS)
    job.last_failure_code = None
    claimed = (job.id, job.attempt_count)
    await session.commit()
  return claimed


async def _record_job_failure(
  session_factory: async_sessionmaker[AsyncSession],
  job_id: uuid.UUID,
  attempt_count: int,
  failure_code: str,
  permanent: bool,
) -> None:
  now = datetime.now(UTC)
  async with session_factory() as session:
    job = await session.scalar(
      select(MonitoringInvestigationJob)
      .where(MonitoringInvestigationJob.id == job_id)
      .with_for_update(),
    )
    if job is None or job.status != "processing":
      return
    if permanent or attempt_count >= _MAX_ATTEMPTS:
      job.status = "failed"
      job.available_at = None
    else:
      delay = min(
        5 * (2 ** max(0, attempt_count - 1)),
        _MAX_RETRY_DELAY_SECONDS,
      )
      job.status = "retry"
      job.available_at = now + timedelta(seconds=delay)
    job.lease_expires_at = None
    job.last_failure_code = failure_code[:64]
    await session.commit()


async def _execute_job(
  session_factory: async_sessionmaker[AsyncSession],
  redis: Redis,
  checkpointer: BaseCheckpointSaver,
  job_id: uuid.UUID,
) -> None:
  async with session_factory() as session:
    job = await session.scalar(
      select(MonitoringInvestigationJob)
      .where(
        MonitoringInvestigationJob.id == job_id,
        MonitoringInvestigationJob.status == "processing",
      )
      .with_for_update(),
    )
    if job is None:
      return
    incident = await session.scalar(
      select(Incident).where(
        Incident.id == job.incident_id,
        Incident.project_id == job.project_id,
      ),
    )
    if incident is None:
      raise PermanentMonitoringJobError("incident_not_found")
    source = await session.scalar(
      select(IncidentSource).where(
        IncidentSource.id == job.source_id,
        IncidentSource.project_id == job.project_id,
        IncidentSource.source_type.in_(("alertmanager", "grafana")),
        IncidentSource.enabled.is_(True),
        IncidentSource.resource_mapping_status == "verified",
      ),
    )
    if source is None:
      raise PermanentMonitoringJobError("monitoring_source_not_verified")
    if incident.status == "resolved":
      job.status = "completed"
      job.completed_at = datetime.now(UTC)
      job.lease_expires_at = None
      await session.commit()
      return
    owner = await session.scalar(
      select(User)
      .join(ProjectMembership, ProjectMembership.user_id == User.id)
      .where(
        ProjectMembership.project_id == job.project_id,
        ProjectMembership.role == "owner",
      )
      .order_by(ProjectMembership.created_at, ProjectMembership.user_id)
      .limit(1),
    )
    if owner is None:
      raise PermanentMonitoringJobError("project_owner_not_found")

    question = (
      "Investigate this incident using the persisted incident evidence and "
      "authorized, project-scoped monitoring tools. Cite evidence and provide "
      "confirmed findings, hypotheses, and key limitations. Do not claim a "
      "change was applied."
    )
    run, _created = await reserve_agent_investigation_run(
      session,
      job.project_id,
      job.incident_id,
      owner,
      question,
      _BUDGET,
      f"monitoring:{job.id}",
    )
    if run.status in {"succeeded", "partial"}:
      job.status = "completed"
      job.completed_at = datetime.now(UTC)
      job.lease_expires_at = None
      await session.commit()
      return
    if run.status in {"failed", "cancelled"}:
      raise PermanentMonitoringJobError("investigation_run_terminal_failure")
    if run.status != "running":
      run.status = "running"
      run.failure_code = None
      run.failure_detail = None
      run.completed_at = None
      run.started_at = datetime.now(UTC)
      run.attempt_count += 1
      await session.commit()

    api_key = settings.GEMINI_API_KEY
    if api_key is None:
      raise RuntimeError("gemini_not_configured")
    async with create_gemini_investigation_client() as client:
      model = GeminiInvestigationModel(
        api_key=api_key.get_secret_value(),
        client=client,
      )
      completed_run, _state = await run_agent_investigation(
        session=session,
        redis=redis,
        run=run,
        user=owner,
        question=question,
        registry=create_tool_registry(include_internet_search=False),
        model=model,
        checkpointer=checkpointer,
        budget=_BUDGET,
      )
    if completed_run.status not in {"succeeded", "partial"}:
      raise PermanentMonitoringJobError("investigation_graph_terminal_failure")
    job.status = "completed"
    job.completed_at = datetime.now(UTC)
    job.lease_expires_at = None
    await session.commit()


async def process_next_monitoring_investigation_job(
  session_factory: async_sessionmaker[AsyncSession],
  redis: Redis,
  checkpointer: BaseCheckpointSaver,
) -> bool:
  claimed = await _claim_next_job(session_factory)
  if claimed is None:
    return False
  job_id, attempt_count = claimed
  permanent = False
  with _tracer.start_as_current_span("monitoring.investigation.process") as span:
    span.set_attribute("opspilot.monitoring_job.id", str(job_id))
    try:
      await _execute_job(session_factory, redis, checkpointer, job_id)
    except asyncio.CancelledError:
      raise
    except PermanentMonitoringJobError as error:
      permanent = True
      span.set_attribute("error.type", type(error).__name__)
      span.set_status(Status(StatusCode.ERROR))
      await _record_job_failure(
        session_factory,
        job_id,
        attempt_count,
        str(error),
        permanent,
      )
      logger.warning(
        "Monitoring investigation job rejected (job_id=%s, reason=%s)",
        job_id,
        str(error),
      )
    except Exception as error:
      span.set_attribute("error.type", type(error).__name__)
      span.set_status(Status(StatusCode.ERROR))
      await _record_job_failure(
        session_factory,
        job_id,
        attempt_count,
        type(error).__name__,
        permanent,
      )
      logger.error(
        "Monitoring investigation job failed (job_id=%s, category=%s)",
        job_id,
        type(error).__name__,
      )
  return True


async def run_monitoring_investigation_worker(
  session_factory: async_sessionmaker[AsyncSession],
  redis: Redis,
  checkpointer: BaseCheckpointSaver,
) -> None:
  while True:
    try:
      did_work = await process_next_monitoring_investigation_job(
        session_factory,
        redis,
        checkpointer,
      )
    except asyncio.CancelledError:
      raise
    except Exception as error:
      logger.error(
        "Monitoring investigation worker iteration failed (category=%s)",
        type(error).__name__,
      )
      await asyncio.sleep(_POLL_INTERVAL_SECONDS)
      continue
    if not did_work:
      await asyncio.sleep(_POLL_INTERVAL_SECONDS)
