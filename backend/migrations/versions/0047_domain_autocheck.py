"""Automatic ownership re-checks of unverified domains and "start the first scan when verified".

external_targets gains:
* verify_until: the end of the 48-hour window in which the background job re-checks the domain every minute.
  Existing unverified domains get a fresh 48 hours from this migration.
* last_check_reason: why the last check failed (wrong_code | not_found | no_answer | wrong_name).
* dns_provider: the DNS host recognised from the NS records.
* scan_on_verify: queue one scan as soon as the target is verified (or approved).

Revision ID: 0047_domain_autocheck
Revises: 0046_device_issue_since
Create Date: 2026-12-14 16:00:00.000000
"""
from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from alembic import op

revision: str = '0047_domain_autocheck'
down_revision: str | None = '0046_device_issue_since'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('external_targets') as batch_op:
        batch_op.add_column(sa.Column('verify_until', sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column('last_check_reason', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('dns_provider', sa.String(length=40), nullable=True))
        batch_op.add_column(sa.Column('scan_on_verify', sa.Boolean(), nullable=False, server_default=sa.false()))
    until = (datetime.now(UTC) + timedelta(hours=48)).replace(tzinfo=None)
    targets = sa.table('external_targets', sa.column('kind', sa.String), sa.column('verified_at', sa.DateTime),
                       sa.column('verify_until', sa.DateTime))
    op.get_bind().execute(targets.update().where(targets.c.kind == 'domain', targets.c.verified_at.is_(None))
                          .values(verify_until=until))


def downgrade() -> None:
    with op.batch_alter_table('external_targets') as batch_op:
        batch_op.drop_column('scan_on_verify')
        batch_op.drop_column('dns_provider')
        batch_op.drop_column('last_check_reason')
        batch_op.drop_column('verify_until')
