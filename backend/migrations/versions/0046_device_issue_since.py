"""Devices: when each failing check was first recorded (fix-by deadlines for device settings).

Existing failures start their clock at the first check-in after the upgrade.

Revision ID: 0046_device_issue_since
Revises: 0045_exec_report_version
Create Date: 2026-12-08 12:00:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0046_device_issue_since'
down_revision: str | None = '0045_exec_report_version'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('devices') as batch_op:
        batch_op.add_column(sa.Column('issue_since', sa.JSON(), nullable=False, server_default='{}'))


def downgrade() -> None:
    with op.batch_alter_table('devices') as batch_op:
        batch_op.drop_column('issue_since')
