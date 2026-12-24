"""initial schema"""
import sqlalchemy as sa
from alembic import op
import app.db


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('audit_log',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('actor', sa.String(length=254), nullable=False),
    sa.Column('action', sa.String(length=60), nullable=False),
    sa.Column('detail', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('audit_log', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_audit_log_at'), ['at'], unique=False)

    op.create_table('cves',
    sa.Column('id', sa.String(length=25), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('cvss', sa.Double(), nullable=True),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('vector', sa.String(length=300), nullable=False),
    sa.Column('published', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('modified', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('epss', sa.Double(), nullable=True),
    sa.Column('kev', sa.Boolean(), nullable=False),
    sa.Column('references', sa.JSON(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('cves', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_cves_published'), ['published'], unique=False)

    op.create_table('iocs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('group_name', sa.String(length=120), nullable=False),
    sa.Column('type', sa.String(length=20), nullable=False),
    sa.Column('value', sa.String(length=1000), nullable=False),
    sa.Column('source', sa.String(length=60), nullable=False),
    sa.Column('confidence', sa.Integer(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('group_name', 'type', 'value')
    )
    with op.batch_alter_table('iocs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iocs_group_name'), ['group_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_iocs_type'), ['type'], unique=False)

    op.create_table('job_runs',
    sa.Column('name', sa.String(length=30), nullable=False),
    sa.Column('requested', sa.Boolean(), nullable=False),
    sa.Column('started_at', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('finished_at', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('ok_at', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('message', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('name')
    )
    op.create_table('ransom_groups',
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('altname', sa.String(length=300), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('victims_count', sa.Integer(), nullable=True),
    sa.Column('first_seen', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('last_seen', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('yara', sa.JSON(), nullable=True),
    sa.Column('notes', sa.JSON(), nullable=True),
    sa.Column('detail_at', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('name')
    )
    op.create_table('ransom_victims',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ext_key', sa.String(length=64), nullable=False),
    sa.Column('victim', sa.Text(), nullable=False),
    sa.Column('group_name', sa.String(length=120), nullable=False),
    sa.Column('domain', sa.String(length=300), nullable=False),
    sa.Column('country', sa.String(length=10), nullable=False),
    sa.Column('industry', sa.String(length=120), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('attack_date', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('discovered', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('leak_url', sa.Text(), nullable=False),
    sa.Column('permalink', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ext_key')
    )
    with op.batch_alter_table('ransom_victims', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_ransom_victims_discovered'), ['discovered'], unique=False)
        batch_op.create_index(batch_op.f('ix_ransom_victims_group_name'), ['group_name'], unique=False)

    op.create_table('settings',
    sa.Column('key', sa.String(length=60), nullable=False),
    sa.Column('value', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_table('users',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('email', sa.String(length=254), nullable=False),
    sa.Column('password_hash', sa.String(length=100), nullable=False),
    sa.Column('role', sa.String(length=10), nullable=False),
    sa.Column('is_active', sa.Boolean(), nullable=False),
    sa.Column('notify_email', sa.String(length=254), nullable=False),
    sa.Column('email_alerts', sa.Boolean(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('email')
    )
    op.create_table('watched_pages',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('url', sa.String(length=1000), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('last_checked', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('url')
    )
    op.create_table('alerts',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('type', sa.String(length=10), nullable=False),
    sa.Column('title', sa.Text(), nullable=False),
    sa.Column('message', sa.Text(), nullable=False),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('link', sa.String(length=300), nullable=False),
    sa.Column('is_read', sa.Boolean(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('email_status', sa.String(length=10), nullable=False),
    sa.Column('email_attempts', sa.Integer(), nullable=False),
    sa.Column('email_next', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('alerts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_alerts_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_alerts_email_status'), ['email_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_alerts_user_id'), ['user_id'], unique=False)

    op.create_table('cpe_ranges',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('cve_id', sa.String(length=25), nullable=False),
    sa.Column('vendor', sa.String(length=200), nullable=False),
    sa.Column('product', sa.String(length=300), nullable=False),
    sa.Column('version', sa.String(length=200), nullable=False),
    sa.Column('update', sa.String(length=200), nullable=False),
    sa.Column('start_incl', sa.String(length=200), nullable=True),
    sa.Column('start_excl', sa.String(length=200), nullable=True),
    sa.Column('end_incl', sa.String(length=200), nullable=True),
    sa.Column('end_excl', sa.String(length=200), nullable=True),
    sa.ForeignKeyConstraint(['cve_id'], ['cves.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('cpe_ranges', schema=None) as batch_op:
        batch_op.create_index('ix_cpe_product_vendor', ['product', 'vendor'], unique=False)
        batch_op.create_index(batch_op.f('ix_cpe_ranges_cve_id'), ['cve_id'], unique=False)

    op.create_table('indicators',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('type', sa.String(length=10), nullable=False),
    sa.Column('value', sa.String(length=254), nullable=False),
    sa.Column('schedule', sa.String(length=10), nullable=False),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('note', sa.Text(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('last_checked', app.db.UTCDateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.Text(), nullable=False),
    sa.Column('next_run', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'type', 'value')
    )
    with op.batch_alter_table('indicators', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_indicators_user_id'), ['user_id'], unique=False)

    op.create_table('notification_log',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('recipient', sa.String(length=254), nullable=False),
    sa.Column('alerts', sa.Integer(), nullable=False),
    sa.Column('status', sa.String(length=10), nullable=False),
    sa.Column('error', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('notification_log', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_notification_log_user_id'), ['user_id'], unique=False)

    op.create_table('products',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('vendor', sa.String(length=120), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('version', sa.String(length=80), nullable=False),
    sa.Column('cpe', sa.String(length=300), nullable=False),
    sa.Column('context', sa.String(length=200), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('products', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_products_user_id'), ['user_id'], unique=False)

    op.create_table('sessions',
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('expires_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('token_hash')
    )
    with op.batch_alter_table('sessions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_sessions_user_id'), ['user_id'], unique=False)

    op.create_table('cve_products',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('cve_id', sa.String(length=25), nullable=False),
    sa.Column('product_id', sa.Integer(), nullable=False),
    sa.Column('matched_on', sa.String(length=300), nullable=False),
    sa.Column('status', sa.String(length=10), nullable=False),
    sa.Column('seen_severity', sa.String(length=10), nullable=False),
    sa.Column('seen_kev', sa.Boolean(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['cve_id'], ['cves.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['product_id'], ['products.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('product_id', 'cve_id')
    )
    with op.batch_alter_table('cve_products', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_cve_products_cve_id'), ['cve_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_cve_products_product_id'), ['product_id'], unique=False)

    op.create_table('findings',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('indicator_id', sa.Integer(), nullable=False),
    sa.Column('source', sa.String(length=60), nullable=False),
    sa.Column('url', sa.Text(), nullable=False),
    sa.Column('title', sa.Text(), nullable=False),
    sa.Column('snippet', sa.Text(), nullable=False),
    sa.Column('content_hash', sa.String(length=64), nullable=False),
    sa.Column('confidence', sa.Integer(), nullable=False),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('status', sa.String(length=15), nullable=False),
    sa.Column('locked', sa.Boolean(), nullable=False),
    sa.Column('seen_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['indicator_id'], ['indicators.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('indicator_id', 'content_hash')
    )
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_findings_indicator_id'), ['indicator_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_findings_seen_at'), ['seen_at'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_findings_seen_at'))
        batch_op.drop_index(batch_op.f('ix_findings_indicator_id'))

    op.drop_table('findings')
    with op.batch_alter_table('cve_products', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_cve_products_product_id'))
        batch_op.drop_index(batch_op.f('ix_cve_products_cve_id'))

    op.drop_table('cve_products')
    with op.batch_alter_table('sessions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_sessions_user_id'))

    op.drop_table('sessions')
    with op.batch_alter_table('products', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_products_user_id'))

    op.drop_table('products')
    with op.batch_alter_table('notification_log', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_notification_log_user_id'))

    op.drop_table('notification_log')
    with op.batch_alter_table('indicators', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_indicators_user_id'))

    op.drop_table('indicators')
    with op.batch_alter_table('cpe_ranges', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_cpe_ranges_cve_id'))
        batch_op.drop_index('ix_cpe_product_vendor')

    op.drop_table('cpe_ranges')
    with op.batch_alter_table('alerts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_alerts_user_id'))
        batch_op.drop_index(batch_op.f('ix_alerts_email_status'))
        batch_op.drop_index(batch_op.f('ix_alerts_created_at'))

    op.drop_table('alerts')
    op.drop_table('watched_pages')
    op.drop_table('users')
    op.drop_table('settings')
    with op.batch_alter_table('ransom_victims', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_ransom_victims_group_name'))
        batch_op.drop_index(batch_op.f('ix_ransom_victims_discovered'))

    op.drop_table('ransom_victims')
    op.drop_table('ransom_groups')
    op.drop_table('job_runs')
    with op.batch_alter_table('iocs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iocs_type'))
        batch_op.drop_index(batch_op.f('ix_iocs_group_name'))

    op.drop_table('iocs')
    with op.batch_alter_table('cves', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_cves_published'))

    op.drop_table('cves')
    with op.batch_alter_table('audit_log', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_log_at'))

    op.drop_table('audit_log')
