# Reproducible, non-root container for external deployment qualification.
# A persistent volume and secret environment variables are mandatory at runtime.
FROM node:22-slim AS browser-build
WORKDIR /build
COPY web ./web
COPY tools/build_browser_runtime.mjs ./tools/build_browser_runtime.mjs
RUN npx jsr add @nostr/tools@2.27.0 \
    && npm install --no-save --no-audit --no-fund esbuild@0.28.2 @noble/hashes@1.8.0 @huggingface/transformers@3.8.1 libp2p@3.6.2 @libp2p/websockets@10.1.31 @libp2p/webtransport@6.0.53 @libp2p/circuit-relay-v2@4.2.22 @libp2p/webrtc@8.0.5 @libp2p/dcutr@3.0.37 @libp2p/identify@4.1.22 @libp2p/noise@17.0.16 @libp2p/yamux@8.0.16 @multiformats/multiaddr@13.0.3 @libp2p/kad-dht@16.4.16 @libp2p/ping@3.1.21 \
    && npx esbuild web/nostr-tools-entry.mjs --bundle --format=iife --target=es2022 --outfile=web/nostr-tools.bundle.js \
    && npx esbuild web/libp2p-browser-entry.mjs --bundle --format=iife --platform=browser --target=es2022 --outfile=web/libp2p-browser.bundle.js \
    && node tools/build_browser_runtime.mjs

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
COPY web/nostr-signaling.js ./public/nostr-signaling.js
COPY web/p2p-artifact-transfer.js ./public/p2p-artifact-transfer.js
COPY web/federation-bootstrap.json ./public/federation-bootstrap.json
COPY web/libp2p-browser-bootstrap.json ./public/libp2p-browser-bootstrap.json
COPY web/iaogpt-model-manifest.json ./public/iaogpt-model-manifest.json
COPY --from=browser-build /build/web/nostr-tools.bundle.js ./public/nostr-tools.bundle.js
COPY --from=browser-build /build/web/libp2p-browser.bundle.js ./public/libp2p-browser.bundle.js
COPY --from=browser-build /build/web/iao-transformers.bundle.js ./public/iao-transformers.bundle.js
COPY --from=browser-build /build/web/onnxruntime ./public/onnxruntime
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
