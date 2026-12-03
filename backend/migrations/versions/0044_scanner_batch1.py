"""Scanner improvements batch 1: vulnerability confidence, per-scan finding events, risk overrides (accepted risks and
severity changes with an end date), scan profile per external target.

* vulnerabilities.confidence is backfilled from where each row came from (app/vulnmatch/confidence.py).
* Accepted external findings had no end date. Each gets a risk override ending 90 days after this migration, with the
  finding's note as the reason, so nothing stays accepted for ever.

Revision ID: 0044_scanner_batch1
Revises: 0043_delivery_via_sentrigis
Create Date: 2026-12-03 09:00:00.000000
"""
from __future__ import annotations

import uuid
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from alembic import op

revision: str = '0044_scanner_batch1'
down_revision: str | None = '0043_delivery_via_sentrigis'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ACCEPTED_DAYS = 90
NO_NOTE = "Accepted before end dates were required"


def _demo_mix(key: str) -> str:
    n = zlib.crc32(key.encode()) % 10
    return "confirmed" if n < 6 else "banner" if n < 9 else "inferred"


def upgrade() -> None:
    # --- vulnerabilities
    with op.batch_alter_table('vulnerabilities') as batch_op:
        batch_op.add_column(sa.Column('confidence', sa.String(length=12), nullable=False, server_default='confirmed'))
        batch_op.add_column(sa.Column('original_severity', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('override_id', sa.String(length=32), nullable=True))
        batch_op.create_index(batch_op.f('ix_vulnerabilities_confidence'), ['confidence'], unique=False)
    conn = op.get_bind()
    vulns = sa.table('vulnerabilities', sa.column('id', sa.String), sa.column('asset_id', sa.String),
                     sa.column('cve_id', sa.String), sa.column('source', sa.String), sa.column('version', sa.String),
                     sa.column('confidence', sa.String))
    conn.execute(vulns.update().where(vulns.c.source == 'external').values(confidence='banner'))
    conn.execute(vulns.update().where(vulns.c.source.in_(('nvd', 'osv', 'eol')),
                                      sa.func.trim(sa.func.coalesce(vulns.c.version, '')).in_(('', '-', '*', 'unknown')))
                 .values(confidence='inferred'))
    for vid, aid, cve in conn.execute(sa.select(vulns.c.id, vulns.c.asset_id, vulns.c.cve_id)
                                      .where(vulns.c.source == 'simulated')).fetchall():
        mix = _demo_mix(f"{aid}|{cve}")
        if mix != 'confirmed':
            conn.execute(vulns.update().where(vulns.c.id == vid).values(confidence=mix))

    # --- external attack surface
    with op.batch_alter_table('external_findings') as batch_op:
        batch_op.add_column(sa.Column('original_severity', sa.String(length=12), nullable=True))
        batch_op.add_column(sa.Column('override_id', sa.String(length=32), nullable=True))
    with op.batch_alter_table('external_scans') as batch_op:
        batch_op.add_column(sa.Column('new_host_names', sa.JSON(), nullable=False, server_default=sa.text("'[]'")))
        batch_op.add_column(sa.Column('changes_recorded', sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table('external_targets') as batch_op:
        batch_op.add_column(sa.Column('scan_profile', sa.String(length=12), nullable=False,
                                      server_default='standard'))

    op.create_table('external_finding_events',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('scan_id', sa.String(length=32), nullable=False),
    sa.Column('finding_id', sa.String(length=32), nullable=False),
    sa.Column('kind', sa.String(length=12), nullable=False),
    sa.Column('at', sa.DateTime(), nullable=False),
    sa.Column('organization_id', sa.String(length=32), nullable=False),
    sa.ForeignKeyConstraint(['finding_id'], ['external_findings.id'], name='fk_external_finding_events_finding_id',
                            ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'],
                            name='fk_external_finding_events_organization_id'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_external_finding_events_scan_id'), 'external_finding_events', ['scan_id'], unique=False)
    op.create_index(op.f('ix_external_finding_events_finding_id'), 'external_finding_events', ['finding_id'],
                    unique=False)
    op.create_index(op.f('ix_external_finding_events_organization_id'), 'external_finding_events',
                    ['organization_id'], unique=False)

    op.create_table('risk_overrides',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('area', sa.String(length=16), nullable=False),
    sa.Column('kind', sa.String(length=12), nullable=False),
    sa.Column('new_severity', sa.String(length=16), nullable=True),
    sa.Column('from_severity', sa.String(length=16), nullable=True),
    sa.Column('scope', sa.String(length=8), nullable=False),
    sa.Column('external_finding_id', sa.String(length=32), nullable=True),
    sa.Column('check_key', sa.String(length=400), nullable=True),
    sa.Column('vulnerability_id', sa.String(length=32), nullable=True),
    sa.Column('cve_id', sa.String(length=32), nullable=True),
    sa.Column('title', sa.String(length=255), nullable=False),
    sa.Column('scope_label', sa.String(length=255), nullable=False),
    sa.Column('reason', sa.String(length=1000), nullable=False),
    sa.Column('created_by', sa.String(length=320), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('until', sa.Date(), nullable=False),
    sa.Column('ended_at', sa.DateTime(), nullable=True),
    sa.Column('ended_by', sa.String(length=320), nullable=True),
    sa.Column('end_reason', sa.String(length=12), nullable=True),
    sa.Column('reminder_sent_at', sa.DateTime(), nullable=True),
    sa.Column('organization_id', sa.String(length=32), nullable=False),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name='fk_risk_overrides_organization_id'),
    sa.PrimaryKeyConstraint('id')
    )
    for col in ('area', 'external_finding_id', 'vulnerability_id', 'cve_id', 'until', 'ended_at', 'organization_id'):
        op.create_index(op.f(f'ix_risk_overrides_{col}'), 'risk_overrides', [col], unique=False)

    # --- accepted findings without an end date: end 90 days from now
    findings = sa.table('external_findings', sa.column('id', sa.String), sa.column('organization_id', sa.String),
                        sa.column('title', sa.String), sa.column('host', sa.String), sa.column('port', sa.Integer),
                        sa.column('severity', sa.String), sa.column('status', sa.String),
                        sa.column('status_note', sa.String), sa.column('status_by', sa.String),
                        sa.column('override_id', sa.String))
    overrides = sa.table('risk_overrides', sa.column('id', sa.String), sa.column('organization_id', sa.String),
                         sa.column('area', sa.String), sa.column('kind', sa.String),
                         sa.column('from_severity', sa.String), sa.column('scope', sa.String),
                         sa.column('external_finding_id', sa.String), sa.column('title', sa.String),
                         sa.column('scope_label', sa.String), sa.column('reason', sa.String),
                         sa.column('created_by', sa.String), sa.column('created_at', sa.DateTime),
                         sa.column('until', sa.Date))
    today = datetime.now(UTC).replace(tzinfo=None)
    until = today.date() + timedelta(days=ACCEPTED_DAYS)
    for f in conn.execute(sa.select(findings).where(findings.c.status == 'accepted')).fetchall():
        oid = uuid.uuid4().hex
        conn.execute(overrides.insert().values(
            id=oid, organization_id=f.organization_id, area='external', kind='accept', from_severity=f.severity,
            scope='this', external_finding_id=f.id, title=(f.title or '')[:255],
            scope_label=f"{f.host}" + (f" · port {f.port}" if f.port else ""),
            reason=((f.status_note or '').strip() or NO_NOTE)[:1000], created_by=f.status_by or 'unknown',
            created_at=today, until=until))
        conn.execute(findings.update().where(findings.c.id == f.id).values(override_id=oid))


def downgrade() -> None:
    for col in ('organization_id', 'ended_at', 'until', 'cve_id', 'vulnerability_id', 'external_finding_id', 'area'):
        op.drop_index(op.f(f'ix_risk_overrides_{col}'), table_name='risk_overrides')
    op.drop_table('risk_overrides')
    op.drop_index(op.f('ix_external_finding_events_organization_id'), table_name='external_finding_events')
    op.drop_index(op.f('ix_external_finding_events_finding_id'), table_name='external_finding_events')
    op.drop_index(op.f('ix_external_finding_events_scan_id'), table_name='external_finding_events')
    op.drop_table('external_finding_events')
    with op.batch_alter_table('external_targets') as batch_op:
        batch_op.drop_column('scan_profile')
    with op.batch_alter_table('external_scans') as batch_op:
        batch_op.drop_column('changes_recorded')
        batch_op.drop_column('new_host_names')
    with op.batch_alter_table('external_findings') as batch_op:
        batch_op.drop_column('override_id')
        batch_op.drop_column('original_severity')
    with op.batch_alter_table('vulnerabilities') as batch_op:
        batch_op.drop_index(batch_op.f('ix_vulnerabilities_confidence'))
        batch_op.drop_column('override_id')
        batch_op.drop_column('original_severity')
        batch_op.drop_column('confidence')
