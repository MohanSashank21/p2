"""Add persistent repository analysis jobs and profiles.

Revision ID: 71d4a9c2e6b8
Revises: ce51a9d84730
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "71d4a9c2e6b8"
down_revision: Union[str, Sequence[str], None] = "ce51a9d84730"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
  op.create_table(
    "repository_analysis_jobs",
    sa.Column("id", sa.Uuid(), nullable=False),
    sa.Column("project_id", sa.Uuid(), nullable=False),
    sa.Column("github_repository_id", sa.Uuid(), nullable=False),
    sa.Column("requested_by_user_id", sa.Uuid(), nullable=True),
    sa.Column(
      "status",
      sa.String(length=16),
      server_default="pending",
      nullable=False,
    ),
    sa.Column("progress", sa.JSON(), server_default="{}", nullable=False),
    sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
    sa.Column("available_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("failure_code", sa.String(length=64), nullable=True),
    sa.Column("failure_detail", sa.Text(), nullable=True),
    sa.Column("analyzed_commit_sha", sa.String(length=64), nullable=True),
    sa.Column("profile", sa.JSON(), nullable=True),
    sa.Column(
      "created_at",
      sa.DateTime(timezone=True),
      server_default=sa.func.now(),
      nullable=False,
    ),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint(
      "status IN ('pending', 'processing', 'retry', 'completed', 'failed')",
      name="ck_repository_analysis_jobs_status",
    ),
    sa.CheckConstraint(
      "attempt_count >= 0",
      name="ck_repository_analysis_jobs_attempt_count",
    ),
    sa.ForeignKeyConstraint(
      ["github_repository_id"],
      ["github_repositories.id"],
      ondelete="CASCADE",
    ),
    sa.ForeignKeyConstraint(
      ["project_id"],
      ["projects.id"],
      ondelete="CASCADE",
    ),
    sa.ForeignKeyConstraint(
      ["requested_by_user_id"],
      ["users.id"],
      ondelete="SET NULL",
    ),
    sa.PrimaryKeyConstraint("id"),
  )
  op.create_index(
    "ix_repository_analysis_jobs_project_id",
    "repository_analysis_jobs",
    ["project_id"],
  )
  op.create_index(
    "ix_repository_analysis_jobs_github_repository_id",
    "repository_analysis_jobs",
    ["github_repository_id"],
  )
  op.create_index(
    "ix_repository_analysis_jobs_requested_by_user_id",
    "repository_analysis_jobs",
    ["requested_by_user_id"],
  )
  op.create_index(
    "ix_repository_analysis_jobs_project_repo_created",
    "repository_analysis_jobs",
    ["project_id", "github_repository_id", "created_at"],
  )
  op.create_index(
    "ix_repository_analysis_jobs_status_available",
    "repository_analysis_jobs",
    ["status", "available_at"],
  )


def downgrade() -> None:
  op.drop_index(
    "ix_repository_analysis_jobs_status_available",
    table_name="repository_analysis_jobs",
  )
  op.drop_index(
    "ix_repository_analysis_jobs_project_repo_created",
    table_name="repository_analysis_jobs",
  )
  op.drop_index(
    "ix_repository_analysis_jobs_requested_by_user_id",
    table_name="repository_analysis_jobs",
  )
  op.drop_index(
    "ix_repository_analysis_jobs_github_repository_id",
    table_name="repository_analysis_jobs",
  )
  op.drop_index(
    "ix_repository_analysis_jobs_project_id",
    table_name="repository_analysis_jobs",
  )
  op.drop_table("repository_analysis_jobs")
