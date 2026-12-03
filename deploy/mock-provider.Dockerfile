# syntax=docker/dockerfile:1
# Mock third-party e-mail/SMS provider for Service 8 (Joseph Awaida, Sprint II). A test double with a
# real provider's API shape; the expected API key comes from MOCK_PROVIDER_API_KEY at run time.
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /srv
RUN pip install --no-cache-dir fastapi==0.143.5 uvicorn==0.54.0 \
 && useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin provider
COPY app/__init__.py app/mock_provider.py /srv/app/
USER provider
EXPOSE 9100
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9100/health', timeout=2)"
CMD ["uvicorn", "app.mock_provider:app", "--host", "0.0.0.0", "--port", "9100"]
