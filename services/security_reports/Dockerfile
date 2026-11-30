# syntax=docker/dockerfile:1
# Service 6: Security Reports (Mohammad Nasrallah, Sprint II)
# Build from the repository root (the shared app package lives there):
#   docker build -f services/security_reports/Dockerfile -t mohammad/security-reports:2.0.0 .
FROM python:3.11-slim

# No secrets are baked into the image: every setting below is a non-sensitive default that
# Compose or `docker run -e` overrides, and the database lives on a mounted volume.
ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     SERVICE_PORT=8006     DATABASE_PATH=/srv/data/security.sqlite3

WORKDIR /srv

# Dependencies first so code changes do not invalidate the cached dependency layer.
COPY services/security_reports/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt  && useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin secsvc  && mkdir -p /srv/data && chown secsvc:secsvc /srv/data

# Only the modules Service 6 imports (the same list PyBuilder stages in build.py).
COPY app/__init__.py app/auth.py app/common.py app/db.py app/errors.py app/models.py app/ratelimit.py app/sprint456_models.py app/reports.py app/reporting.py app/circuit.py app/schema.sql app/sprint123_schema.sql app/sprint456_schema.sql app/sprint456_indexes.sql /srv/app/

USER secsvc
# Persistent SQLite database shared with the other services through a named volume.
VOLUME ["/srv/data"]
EXPOSE 8006

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3   CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/Mohammad-Nasrallah/health' % os.environ['SERVICE_PORT'], timeout=2)"

CMD ["sh", "-c", "exec uvicorn app.reports:app --host 0.0.0.0 --port ${SERVICE_PORT}"]
