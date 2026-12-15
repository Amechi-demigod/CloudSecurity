"""Executive report schedules: which version is sent (summary | full).

Existing schedules keep sending the Summary.

Revision ID: 0045_exec_report_version
Revises: 0044_scanner_batch1
Create Date: 2026-12-07 18:00:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0045_exec_report_version'
down_revision: str | None = '0044_scanner_batch1'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('executive_report_subscriptions') as batch_op:
        batch_op.add_column(sa.Column('version', sa.String(length=8), nullable=False, server_default='summary'))


def downgrade() -> None:
    with op.batch_alter_table('executive_report_subscriptions') as batch_op:
        batch_op.drop_column('version')
