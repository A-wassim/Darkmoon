"""notification choices and ransomware victim alerts"""
import sqlalchemy as sa
from alembic import op
import app.db

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('victim_rules',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('country', sa.String(length=10), nullable=False),
    sa.Column('industry', sa.String(length=120), nullable=False),
    sa.Column('group_name', sa.String(length=120), nullable=False),
    sa.Column('after_id', sa.Integer(), nullable=False),
    sa.Column('created_at', app.db.UTCDateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'country', 'industry', 'group_name')
    )
    op.create_index('ix_victim_rules_user_id', 'victim_rules', ['user_id'])
    op.create_table('victim_notices',
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('victim_id', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['victim_id'], ['ransom_victims.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('user_id', 'victim_id')
    )
    # Plain add_column, never a batch rebuild: see 0002.
    op.add_column('users', sa.Column('alert_prefs', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
    op.add_column('alerts', sa.Column('in_app', sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.execute("UPDATE ransom_victims SET industry = '' WHERE industry = 'Not Found'")


def downgrade() -> None:
    raise NotImplementedError("Undoing this could delete data. Restore the backup made before the update instead.")
