# syntax=docker/dockerfile:1
# Service 8: Notification and Alert Management (Joseph Awaida, Sprint II)
# Build from the repository root (the shared app package lives there):
#   docker build -f services/notification_management/Dockerfile -t team435l/notification-management:2.0.0 .
FROM python:3.11-slim

# No secrets are baked into the image: every setting is a non-sensitive default that Compose or
# `docker run -e` overrides, and the database lives on a mounted volume.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVICE_PORT=8008 \
    DATABASE_PATH=/srv/data/security.sqlite3

WORKDIR /srv

# Dependencies first so code changes do not invalidate the cached dependency layer.
COPY services/notification_management/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
 && useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin secsvc \
 && mkdir -p /srv/data && chown secsvc:secsvc /srv/data

# Only the modules Service 8 imports, plus every schema file db.initialize() executes.
COPY app/__init__.py app/auth.py app/common.py app/db.py app/errors.py app/models.py app/notifications.py app/integration.py app/notify_provider.py /srv/app/
COPY app/*.sql /srv/app/

USER secsvc
VOLUME ["/srv/data"]
EXPOSE 8008

# Sprint II readiness probe: the container is healthy only when its dependencies are usable.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/Joseph-Awaida/health' % os.environ['SERVICE_PORT'], timeout=2)"

CMD ["sh", "-c", "exec uvicorn app.notifications:app --host 0.0.0.0 --port ${SERVICE_PORT}"]
