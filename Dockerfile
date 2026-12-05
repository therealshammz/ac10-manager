# Root-driven Tenda AC10 manager — minimal, stdlib-first image.
# The image itself defaults to loopback; docker-compose.yml opts into the
# container 0.0.0.0 bind and publishes the port on the host loopback only.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TENDA_DASH_PORT=8090

# openssl provides the AES CLI fallback when pycryptodome is absent.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY src ./src
RUN mkdir -p /app/state && chown -R appuser:appuser /app
ENV TENDA_STATE_DIR=/app/state
USER appuser

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=6s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/' % os.environ.get('TENDA_DASH_PORT', '8090'), timeout=4).read()" || exit 1

ENTRYPOINT ["python3", "src/dash.py"]
