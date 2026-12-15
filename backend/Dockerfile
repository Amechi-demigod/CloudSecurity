# syntax=docker/dockerfile:1
# Production image for the CNAPP API: multi-stage, non-root, gunicorn + uvicorn workers.

ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt .
RUN pip install -r requirements.txt

FROM python:${PYTHON_VERSION}-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    # Local/docker-compose default; production sets DATABASE_URL to PostgreSQL.
    DATABASE_URL=sqlite:////data/cnapp.db \
    PORT=8000 \
    WEB_CONCURRENCY=2 \
    # The root file system is read-only: fontconfig / Pango (WeasyPrint) cache into /tmp (a tmpfs).
    XDG_CACHE_HOME=/tmp/.cache
# Full executive report (HTML -> PDF with WeasyPrint): Pango, HarfBuzz and fontconfig from Debian (same packages on
# amd64 and arm64) and DejaVu Sans as the fallback font. The Figtree fonts are vendored in app/reports/fonts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 \
        libfontconfig1 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 cnapp \
    && useradd --uid 10001 --gid cnapp --no-create-home --shell /usr/sbin/nologin cnapp \
    && mkdir -p /data/geoip && chown -R cnapp:cnapp /data
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --chown=root:root alembic.ini gunicorn.conf.py ./
COPY --chown=root:root migrations ./migrations
COPY --chown=root:root app ./app
# Generic agent installers + manifest.json (placed here by CI; README only otherwise).
COPY --chown=root:root installers ./installers

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/api/health', timeout=4)"]
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app.main:app"]
