"""add review notes to alerts

Revision ID: 0008_add_alert_review_notes
Revises: c360b11bc6e4
Create Date: 2026-07-06
"""

from typing import Sequence, Union

from alembic import op


revision: str = "0008_add_alert_review_notes"
down_revision: Union[str, Sequence[str], None] = "c360b11bc6e4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS review_notes TEXT")


def downgrade() -> None:
    op.drop_column("alerts", "review_notes")
