from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
  CheckConstraint,
  DateTime,
  ForeignKey,
  String,
  Uuid,
  func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class MonitoringInvestigationJob(Base):
  __tablename__ = "monitoring_investigation_jobs"
  __table_args__ = (
    CheckConstraint(
      "status IN ('pending', 'processing', 'retry', 'completed', 'failed')",
      name="ck_monitoring_investigation_jobs_status",
    ),
    CheckConstraint(
      "attempt_count >= 0",
      name="ck_monitoring_investigation_jobs_attempt_count",
    ),
  )

  id: Mapped[uuid.UUID] = mapped_column(
    Uuid(as_uuid=True),
    primary_key=True,
    default=uuid.uuid4,
  )
  project_id: Mapped[uuid.UUID] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("projects.id", ondelete="CASCADE"),
    nullable=False,
    index=True,
  )
  source_id: Mapped[uuid.UUID] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("incident_sources.id", ondelete="CASCADE"),
    nullable=False,
    index=True,
  )
  incident_id: Mapped[uuid.UUID] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("incidents.id", ondelete="CASCADE"),
    nullable=False,
    unique=True,
  )
  status: Mapped[str] = mapped_column(
    String(16),
    nullable=False,
    default="pending",
    server_default="pending",
    index=True,
  )
  attempt_count: Mapped[int] = mapped_column(
    nullable=False,
    default=0,
    server_default="0",
  )
  available_at: Mapped[datetime | None] = mapped_column(
    DateTime(timezone=True),
    nullable=True,
  )
  lease_expires_at: Mapped[datetime | None] = mapped_column(
    DateTime(timezone=True),
    nullable=True,
  )
  last_failure_code: Mapped[str | None] = mapped_column(
    String(64),
    nullable=True,
  )
  created_at: Mapped[datetime] = mapped_column(
    DateTime(timezone=True),
    server_default=func.now(),
    nullable=False,
  )
  completed_at: Mapped[datetime | None] = mapped_column(
    DateTime(timezone=True),
    nullable=True,
  )
