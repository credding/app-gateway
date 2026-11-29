FROM python:3.15-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

VOLUME ["/settings", "/data"]

ENV SETTINGS_DIR=/settings \
    DATA_DIR=/data

WORKDIR /app

COPY pyproject.toml uv.lock /app/
RUN uv sync --no-dev --locked --no-cache --no-install-project

COPY . /app
RUN uv sync --no-dev --locked --no-cache --no-editable

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"]


CMD ["/app/.venv/bin/fastapi", "run"]
