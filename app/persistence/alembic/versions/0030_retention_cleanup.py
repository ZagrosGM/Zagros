"""Drop the redundant single-column ip_activity.last_seen index (issue #3).

Revision ID: 0030_retention_cleanup
Revises: 0029_usage_factors

``ix_ip_activity_last_seen`` duplicates the trailing column of the three
composite indexes created in 0014 (``ix_ip_activity_user_last``,
``ix_ip_activity_core_last``, ``ix_ip_activity_node_last``). Every query that
filters or orders on ``last_seen`` also filters by user/core/node, so the
composites serve them; the standalone index only added write cost and disk to
a table that is now retention-bounded (30 days, see app.jobs.usage_retention).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0030_retention_cleanup"
down_revision = "0029_usage_factors"
branch_labels = None
depends_on = None

_TABLE = "ip_activity"
_REDUNDANT = "ix_ip_activity_last_seen"


def upgrade() -> None:
    existing = {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes(_TABLE)}
    if _REDUNDANT in existing:
        op.drop_index(_REDUNDANT, table_name=_TABLE)


def downgrade() -> None:
    existing = {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes(_TABLE)}
    if _REDUNDANT not in existing:
        op.create_index(_REDUNDANT, _TABLE, ["last_seen"])
