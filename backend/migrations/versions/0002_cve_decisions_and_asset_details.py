"""cve decisions and asset details"""
import sqlalchemy as sa
from alembic import op
import app.db


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('cve_decisions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('link_id', sa.Integer(), nullable=False),
    sa.Column('at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.Column('actor', sa.String(length=254), nullable=False),
    sa.Column('action', sa.String(length=20), nullable=False),
    sa.Column('note', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['link_id'], ['cve_products.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_cve_decisions_link_id', 'cve_decisions', ['link_id'])

    # Plain add_column on purpose. A batch rebuild on SQLite drops the old table, and that deletes the
    # rows of other tables that point to it (products -> cve_products).
    op.add_column('cpe_ranges', sa.Column('needs', sa.String(length=300), nullable=False, server_default=sa.text("''")))
    op.add_column('cve_products', sa.Column('confidence', sa.String(length=10), nullable=False, server_default=sa.text("'possible'")))
    op.add_column('cve_products', sa.Column('doubt', sa.String(length=300), nullable=False, server_default=sa.text("''")))
    op.add_column('cve_products', sa.Column('reviewed', sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column('cve_products', sa.Column('current', sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.add_column('cve_products', sa.Column('reason', sa.Text(), nullable=False, server_default=sa.text("''")))
    op.add_column('cve_products', sa.Column('review_by', app.db.UTCDateTime(timezone=True), nullable=True))
    op.add_column('products', sa.Column('purl', sa.String(length=300), nullable=False, server_default=sa.text("''")))
    op.add_column('products', sa.Column('platform', sa.String(length=10), nullable=False, server_default=sa.text("''")))
    op.add_column('products', sa.Column('importance', sa.String(length=10), nullable=False, server_default=sa.text("'normal'")))
    op.add_column('products', sa.Column('also', sa.JSON(), nullable=False, server_default=sa.text("'[]'")))
    op.add_column('products', sa.Column('osv', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
    op.add_column('products', sa.Column('osv_error', sa.Text(), nullable=False, server_default=sa.text("''")))

    # Matching now reads more from each CVE, so load the data again as soon as the worker starts.
    op.execute("UPDATE job_runs SET requested = true WHERE name = 'cve'")


def downgrade() -> None:
    raise NotImplementedError("Undoing this could delete data. Restore the backup made before the update instead.")
