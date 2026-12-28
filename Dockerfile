# Reproducible, non-root container for external deployment qualification.
# A persistent volume and secret environment variables are mandatory at runtime.
FROM mirror.gcr.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    IAO_STATE_DIR=/var/lib/iao \
    OMEGA_STATE_DIR=/var/lib/iao \
    IAO_CORPUS_DIR=/app/knowledge \
    IAO_NETWORK_DISCOVERY_CONFIG=/app/config/network-discovery.json

WORKDIR /app

COPY pyproject.toml README.md ./
COPY apps ./apps
COPY omega ./omega
COPY tools ./tools
COPY docs/corpus ./knowledge
COPY config/network-discovery.json ./config/network-discovery.json
COPY web/index.html ./public/index.html
COPY web/iaogpt-gpt.html ./public/iaogpt-gpt.html
COPY web/iaogpt-gpt.js ./public/iaogpt-gpt.js
COPY web/hostless-federation.js ./public/hostless-federation.js
COPY web/iao-sw.js ./public/iao-sw.js
COPY web/manifest.webmanifest ./public/manifest.webmanifest
COPY web/invitation-feed.json ./public/invitation-feed.json
COPY web/invitation-feed.xml ./public/invitation-feed.xml
COPY web/invitation-atom.xml ./public/invitation-atom.xml
COPY web/device-authority.js ./public/device-authority.js
COPY web/operator-identity.js ./public/operator-identity.js
COPY web/federation ./public/federation

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libgmp-dev libgmp10 \
    && apt-mark manual libgmp10 \
    && python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir '.[p2p,tor]' \
    && apt-get purge -y --auto-remove build-essential libgmp-dev \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system iao \
    && useradd --system --gid iao --home-dir /home/iao --create-home iao \
    && mkdir -p /var/lib/iao /app/knowledge /home/iao/.config/iao \
    && chown -R iao:iao /var/lib/iao /app /home/iao/.config

VOLUME ["/var/lib/iao"]
USER iao

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health/live', timeout=3).read()"

# Start the process supervisor, not the API alone. The supervisor owns API +
# durable task worker lifecycle and handles SIGTERM/SIGINT for both children.
CMD ["python", "-m", "omega.runtime_supervisor"]
