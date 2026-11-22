"""Add durable monitoring-triggered AI investigation jobs.

Revision ID: ce51a9d84730
Revises: ca4e18d2b907
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "ce51a9d84730"
down_revision: Union[str, Sequence[str], None] = "ca4e18d2b907"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
  op.create_table(
    "monitoring_investigation_jobs",
    sa.Column("id", sa.Uuid(), nullable=False),
    sa.Column("project_id", sa.Uuid(), nullable=False),
    sa.Column("source_id", sa.Uuid(), nullable=False),
    sa.Column("incident_id", sa.Uuid(), nullable=False),
    sa.Column(
      "status",
      sa.String(length=16),
      server_default="pending",
      nullable=False,
    ),
    sa.Column(
      "attempt_count",
      sa.Integer(),
      server_default="0",
      nullable=False,
    ),
    sa.Column("available_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("last_failure_code", sa.String(length=64), nullable=True),
    sa.Column(
      "created_at",
      sa.DateTime(timezone=True),
      server_default=sa.func.now(),
      nullable=False,
    ),
    sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint(
      "status IN ('pending', 'processing', 'retry', 'completed', 'failed')",
      name="ck_monitoring_investigation_jobs_status",
    ),
    sa.CheckConstraint(
      "attempt_count >= 0",
      name="ck_monitoring_investigation_jobs_attempt_count",
    ),
    sa.ForeignKeyConstraint(
      ["incident_id"],
      ["incidents.id"],
      ondelete="CASCADE",
    ),
    sa.ForeignKeyConstraint(
      ["project_id"],
      ["projects.id"],
      ondelete="CASCADE",
    ),
    sa.ForeignKeyConstraint(
      ["source_id"],
      ["incident_sources.id"],
      ondelete="CASCADE",
    ),
    sa.PrimaryKeyConstraint("id"),
    sa.UniqueConstraint("incident_id"),
  )
  op.create_index(
    "ix_monitoring_investigation_jobs_project_id",
    "monitoring_investigation_jobs",
    ["project_id"],
  )
  op.create_index(
    "ix_monitoring_investigation_jobs_source_id",
    "monitoring_investigation_jobs",
    ["source_id"],
  )
  op.create_index(
    "ix_monitoring_investigation_jobs_status",
    "monitoring_investigation_jobs",
    ["status"],
  )


def downgrade() -> None:
  op.drop_index(
    "ix_monitoring_investigation_jobs_status",
    table_name="monitoring_investigation_jobs",
  )
  op.drop_index(
    "ix_monitoring_investigation_jobs_source_id",
    table_name="monitoring_investigation_jobs",
  )
  op.drop_index(
    "ix_monitoring_investigation_jobs_project_id",
    table_name="monitoring_investigation_jobs",
  )
  op.drop_table("monitoring_investigation_jobs")
