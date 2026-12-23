"""read ransom notes again: harmless download sites were listed as IoCs"""
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # They were copied from stored notes, and come back without the harmless ones when a group is fetched again.
    op.execute("UPDATE ransom_groups SET detail_at = NULL WHERE name IN (SELECT group_name FROM iocs WHERE source = 'Ransom note')")
    op.execute("DELETE FROM iocs WHERE source = 'Ransom note'")


def downgrade() -> None:
    pass
