"""ransomware library: rule and note files, group profiles"""
import sqlalchemy as sa
from alembic import op
import app.db

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    files = op.create_table('ransom_files',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('group_name', sa.String(length=120), nullable=False),
    sa.Column('kind', sa.String(length=10), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('content', sa.Text(), nullable=False),
    sa.Column('fetched_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('group_name', 'kind', 'name')
    )
    op.create_index('ix_ransom_files_group_name', 'ransom_files', ['group_name'])
    op.create_index('ix_ransom_files_kind', 'ransom_files', ['kind'])
    # Plain add_column, never a batch rebuild: see 0002.
    op.add_column('ransom_groups', sa.Column('profile', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
    op.add_column('ransom_groups', sa.Column('detail_pro', sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column('ransom_groups', sa.Column('wanted_at', app.db.UTCDateTime(timezone=True), nullable=True))

    # Move files out of the old JSON columns.
    old = sa.table('ransom_groups', sa.column('name'), sa.column('yara', sa.JSON()), sa.column('notes', sa.JSON()))
    rows = {}
    for name, yara, notes in op.get_bind().execute(sa.select(old)).all():
        for kind, items, key in (('yara', yara, 'filename'), ('note', notes, 'name')):
            for x in items if isinstance(items, list) else []:
                file = (x.get(key) or 'unnamed')[:200]
                if x.get('content'):
                    rows[name, kind, file] = {'group_name': name, 'kind': kind, 'name': file, 'content': x['content'], 'fetched_at': app.db.now()}
    if rows:
        op.bulk_insert(files, list(rows.values()))
    op.execute("ALTER TABLE ransom_groups DROP COLUMN yara")
    op.execute("ALTER TABLE ransom_groups DROP COLUMN notes")
    # Group profiles come with the hourly job: do not wait for it.
    op.execute("UPDATE job_runs SET requested = true WHERE name = 'ransomware'")


def downgrade() -> None:
    raise NotImplementedError("Undoing this could delete data. Restore the backup made before the update instead.")
