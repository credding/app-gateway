#!/usr/bin/env python3

from alembic import command
from alembic.config import Config

from app_gateway.settings import DATA_DIR

DATABASES = ("policy", "session")


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    run_db_migrations()


def run_db_migrations() -> None:
    for database in DATABASES:
        config = Config(
            file_="alembic.ini",
            ini_section=database,
            toml_file="pyproject.toml",
        )
        command.upgrade(config, "head")


if __name__ == "__main__":
    main()
