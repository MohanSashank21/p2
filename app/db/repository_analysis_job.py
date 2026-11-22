from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
  CheckConstraint,
  DateTime,
  ForeignKey,
  Index,
  Integer,
  JSON,
  String,
  Text,
  Uuid,
  func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RepositoryAnalysisJob(Base):
  __tablename__ = "repository_analysis_jobs"
  __table_args__ = (
    CheckConstraint(
      "status IN ('pending', 'processing', 'retry', 'completed', 'failed')",
      name="ck_repository_analysis_jobs_status",
    ),
    CheckConstraint(
      "attempt_count >= 0",
      name="ck_repository_analysis_jobs_attempt_count",
    ),
    Index(
      "ix_repository_analysis_jobs_project_repo_created",
      "project_id",
      "github_repository_id",
      "created_at",
    ),
    Index(
      "ix_repository_analysis_jobs_status_available",
      "status",
      "available_at",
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
  github_repository_id: Mapped[uuid.UUID] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("github_repositories.id", ondelete="CASCADE"),
    nullable=False,
    index=True,
  )
  requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("users.id", ondelete="SET NULL"),
    nullable=True,
    index=True,
  )
  status: Mapped[str] = mapped_column(
    String(16),
    nullable=False,
    default="pending",
    server_default="pending",
  )
  progress: Mapped[dict] = mapped_column(
    JSON,
    nullable=False,
    default=dict,
    server_default="{}",
  )
  attempt_count: Mapped[int] = mapped_column(
    Integer,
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
  failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
  failure_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
  analyzed_commit_sha: Mapped[str | None] = mapped_column(
    String(64),
    nullable=True,
  )
  profile: Mapped[dict | None] = mapped_column(JSON, nullable=True)
  created_at: Mapped[datetime] = mapped_column(
    DateTime(timezone=True),
    server_default=func.now(),
    nullable=False,
  )
  started_at: Mapped[datetime | None] = mapped_column(
    DateTime(timezone=True),
    nullable=True,
  )
  completed_at: Mapped[datetime | None] = mapped_column(
    DateTime(timezone=True),
    nullable=True,
  )
