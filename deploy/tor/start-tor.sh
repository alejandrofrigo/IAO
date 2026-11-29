#!/bin/sh

mkdir -p /run/iao-onion
chmod 0755 /run/iao-onion

tor -f /etc/tor/torrc &
tor_pid=$!

stop_tor() {
    kill -TERM "$tor_pid" 2>/dev/null || true
    wait "$tor_pid" 2>/dev/null || true
    exit 0
}

trap stop_tor INT TERM

while kill -0 "$tor_pid" 2>/dev/null; do
    source_file=/var/lib/tor/iao/hostname
    target_file=/run/iao-onion/hostname
    temporary_file=/run/iao-onion/hostname.tmp
    if [ -f "$source_file" ] && [ ! -L "$source_file" ]; then
        if cp "$source_file" "$temporary_file"; then
            chmod 0444 "$temporary_file"
            mv -f "$temporary_file" "$target_file"
        fi
    fi
    sleep 2
done

wait "$tor_pid"
