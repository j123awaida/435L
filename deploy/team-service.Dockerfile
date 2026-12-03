# syntax=docker/dockerfile:1
# Utility image (Sprint II): the seed job and the notification worker run from the shared app package.
# Service 1 (identity: login and sessions) is required by all three services; Services 2, 3 and 7
# are sources for Service 6 reports. Their code is unchanged; this only packages it.
#   docker build -f deploy/team-service.Dockerfile --build-arg APP_MODULE=app.users:app .
FROM python:3.11-slim

ARG APP_MODULE=app.users:app
ARG SERVICE_PORT=8000
ARG HEALTH_PATH=/Hassan-Nasrallah/health
ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     APP_MODULE=${APP_MODULE}     SERVICE_PORT=${SERVICE_PORT}     HEALTH_PATH=${HEALTH_PATH}     DATABASE_PATH=/srv/data/security.sqlite3

WORKDIR /srv
COPY deploy/team-requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt  && useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin secsvc  && mkdir -p /srv/data && chown secsvc:secsvc /srv/data
COPY app /srv/app
COPY scripts/seed_hassan.py scripts/seed_mohammad.py scripts/notification_worker.py /srv/scripts/

USER secsvc
VOLUME ["/srv/data"]
EXPOSE ${SERVICE_PORT}
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3   CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s%s' % (os.environ['SERVICE_PORT'], os.environ['HEALTH_PATH']), timeout=2)"
CMD ["sh", "-c", "exec uvicorn ${APP_MODULE} --host 0.0.0.0 --port ${SERVICE_PORT}"]
