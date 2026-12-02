"""open access grants

Adds app_access_grant next to app_access_rule. Triggers keep the two in sync, so
releases using either table can run against the same database.

Revision ID: 7c1d9e4ab052
Revises: 59e55ec4b33c
Create Date: 2026-12-02 16:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "7c1d9e4ab052"
down_revision: str | Sequence[str] | None = "59e55ec4b33c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Open grants (any_app = 1) are never mirrored: app_access_rule requires an app.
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
    op.create_table(
        "app_access_grant",
        sa.Column("join_key", sa.INTEGER(), nullable=False),
        sa.Column("grant_id", sa.TEXT(), nullable=False),
        sa.Column("any_app", sa.INTEGER(), nullable=False),
        sa.Column("app_key", sa.INTEGER(), nullable=True),
        sa.Column("resource_key", sa.INTEGER(), nullable=False),
        sa.Column("access_type", sa.TEXT(), nullable=False),
        sa.Column("created_at", sa.INTEGER(), nullable=False),
        sa.Column("updated_at", sa.INTEGER(), nullable=False),
        sa.CheckConstraint(
            "any_app IN (0, 1) AND (any_app = 1) = (app_key IS NULL)",
            name="ck_app_access_grant_any_app",
        ),
        sa.ForeignKeyConstraint(["app_key"], ["app.join_key"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["resource_key"], ["resource.join_key"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("join_key"),
        sqlite_strict=True,
    )
    with op.batch_alter_table("app_access_grant", schema=None) as batch_op:
        batch_op.create_index(
            "ix_app_access_grant_resource", ["resource_key"], unique=False
        )
        batch_op.create_index(
            "uq_app_access_grant_any_app_resource_access_type",
            ["resource_key", "access_type"],
            unique=True,
            sqlite_where=sa.text("any_app = 1"),
        )
        batch_op.create_index(
            "uq_app_access_grant_app_resource_access_type",
            ["app_key", "resource_key", "access_type"],
            unique=True,
        )
        batch_op.create_index("uq_app_access_grant_grant_id", ["grant_id"], unique=True)

    # Triggers go in before the copy, so no concurrent write falls between them.
    for name, body in _SYNC_TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")
    op.execute(
        "INSERT INTO app_access_grant (grant_id, any_app, app_key,"
        " resource_key, access_type, created_at, updated_at)"
        " SELECT rule_id, 0, app_key,"
        " resource_key, access_type, created_at, updated_at FROM app_access_rule"
        " WHERE rule_id NOT IN (SELECT grant_id FROM app_access_grant)"
        " ORDER BY join_key"
    )


def downgrade() -> None:
    for name in _SYNC_TRIGGERS:
        op.execute(f"DROP TRIGGER {name}")
    op.drop_table("app_access_grant")
