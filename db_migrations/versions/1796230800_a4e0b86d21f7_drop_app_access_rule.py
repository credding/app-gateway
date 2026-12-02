"""drop app_access_rule

Revision ID: a4e0b86d21f7
Revises: 7c1d9e4ab052
Create Date: 2026-12-02 17:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a4e0b86d21f7"
down_revision: str | Sequence[str] | None = "7c1d9e4ab052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Same triggers as 7c1d9e4ab052, restored on downgrade.
_SYNC_TRIGGERS = {
    "tr_app_access_rule_insert": """
        AFTER INSERT ON app_access_rule
        BEGIN
            INSERT INTO app_access_grant (grant_id, any_app, app_key,
                resource_key, access_type, created_at, updated_at)
            SELECT new.rule_id, 0, new.app_key,
                new.resource_key, new.access_type, new.created_at, new.updated_at
            WHERE NOT EXISTS (
                SELECT 1 FROM app_access_grant WHERE grant_id = new.rule_id
            );
        END
    """,
    "tr_app_access_rule_delete": """
        AFTER DELETE ON app_access_rule
        BEGIN
            DELETE FROM app_access_grant WHERE grant_id = old.rule_id;
        END
    """,
    "tr_app_access_grant_insert": """
        AFTER INSERT ON app_access_grant WHEN new.any_app = 0
        BEGIN
            INSERT INTO app_access_rule (rule_id, app_key,
                resource_key, access_type, created_at, updated_at)
            SELECT new.grant_id, new.app_key,
                new.resource_key, new.access_type, new.created_at, new.updated_at
            WHERE NOT EXISTS (
                SELECT 1 FROM app_access_rule WHERE rule_id = new.grant_id
            );
        END
    """,
    "tr_app_access_grant_delete": """
        AFTER DELETE ON app_access_grant WHEN old.any_app = 0
        BEGIN
            DELETE FROM app_access_rule WHERE rule_id = old.grant_id;
        END
    """,
}


def upgrade() -> None:
    # Triggers go first, so dropping the table cannot delete any grants.
    for name in _SYNC_TRIGGERS:
        op.execute(f"DROP TRIGGER {name}")
    op.drop_table("app_access_rule")


def downgrade() -> None:
    op.create_table(
        "app_access_rule",
        sa.Column("join_key", sa.INTEGER(), nullable=False),
        sa.Column("app_key", sa.INTEGER(), nullable=False),
        sa.Column("resource_key", sa.INTEGER(), nullable=False),
        sa.Column("access_type", sa.TEXT(), nullable=False),
        sa.Column("created_at", sa.INTEGER(), nullable=False),
        sa.Column("updated_at", sa.INTEGER(), nullable=False),
        sa.Column("rule_id", sa.TEXT(), nullable=False),
        sa.ForeignKeyConstraint(["app_key"], ["app.join_key"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["resource_key"], ["resource.join_key"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("join_key"),
        sqlite_strict=True,
    )
    with op.batch_alter_table("app_access_rule", schema=None) as batch_op:
        batch_op.create_index(
            "ix_app_access_rule_resource", ["resource_key"], unique=False
        )
        batch_op.create_index(
            "uq_app_access_rule_app_resource_access_type",
            ["app_key", "resource_key", "access_type"],
            unique=True,
        )
        batch_op.create_index("uq_app_access_rule_rule_id", ["rule_id"], unique=True)

    # Triggers go in before the copy, so no concurrent write falls between them.
    for name, body in _SYNC_TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")
    op.execute(
        "INSERT INTO app_access_rule (rule_id, app_key,"
        " resource_key, access_type, created_at, updated_at)"
        " SELECT grant_id, app_key,"
        " resource_key, access_type, created_at, updated_at FROM app_access_grant"
        " WHERE any_app = 0"
        " AND grant_id NOT IN (SELECT rule_id FROM app_access_rule)"
        " ORDER BY join_key"
    )
