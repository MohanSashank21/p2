"""Add explicit project resource mappings to monitoring sources.

Revision ID: ca4e18d2b907
Revises: c8d1e4f6a902
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "ca4e18d2b907"
down_revision: Union[str, Sequence[str], None] = "c8d1e4f6a902"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
  op.add_column(
    "incident_sources",
    sa.Column("resource_mapping", sa.JSON(), nullable=True),
  )
  op.add_column(
    "incident_sources",
    sa.Column(
      "resource_mapping_status",
      sa.String(length=16),
      server_default="unverified",
      nullable=False,
    ),
  )
  op.add_column(
    "incident_sources",
    sa.Column(
      "resource_mapping_verified_at",
      sa.DateTime(timezone=True),
      nullable=True,
    ),
  )
  op.create_check_constraint(
    "ck_incident_sources_resource_mapping_status",
    "incident_sources",
    "resource_mapping_status IN ('unverified', 'verified', 'unavailable')",
  )


def downgrade() -> None:
  op.drop_constraint(
    "ck_incident_sources_resource_mapping_status",
    "incident_sources",
    type_="check",
  )
  op.drop_column("incident_sources", "resource_mapping_verified_at")
  op.drop_column("incident_sources", "resource_mapping_status")
  op.drop_column("incident_sources", "resource_mapping")
