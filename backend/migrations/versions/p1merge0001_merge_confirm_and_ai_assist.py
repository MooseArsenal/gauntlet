"""merge the sign-up confirmation and AI assist branches

Both g1confirm0001 and n1aiassist0001 were written against l5pack0001 and
merged separately, which left two heads and made `alembic upgrade head` fail.
This revision joins them. It changes nothing in the schema, so a database
already at either head (or at both) upgrades cleanly.

Revision ID: p1merge0001
Revises: g1confirm0001, n1aiassist0001
Create Date: 2026-12-20 12:00:00.000000
"""
from typing import Sequence, Union


revision: str = 'p1merge0001'
down_revision: Union[str, Sequence[str], None] = ('g1confirm0001', 'n1aiassist0001')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
