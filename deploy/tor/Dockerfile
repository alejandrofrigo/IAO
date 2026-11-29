FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends tor python3-minimal ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor /var/lib/tor/iao \
    && install -d -o debian-tor -g debian-tor -m 0755 /run/iao-onion

COPY deploy/tor/torrc /etc/tor/torrc
COPY deploy/tor/start-tor.sh /usr/local/bin/start-tor
RUN chmod 0644 /etc/tor/torrc && chmod 0755 /usr/local/bin/start-tor

USER debian-tor
EXPOSE 9050
ENTRYPOINT ["/usr/local/bin/start-tor"]
