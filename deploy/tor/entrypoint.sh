#!/bin/sh
set -eu
install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor /var/lib/tor/iao
exec tor -f /etc/tor/torrc
