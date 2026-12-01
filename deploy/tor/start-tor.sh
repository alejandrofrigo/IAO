#!/bin/sh

mkdir -p /run/iao-onion
chmod 0755 /run/iao-onion

tor -f /etc/tor/torrc &
tor_pid=$!

publish_hostname() {
    source_file=/var/lib/tor/iao/hostname
    target_file=/run/iao-onion/hostname
    temporary_file=/run/iao-onion/hostname.tmp
    while :; do
        if ! kill -0 "$tor_pid" 2>/dev/null; then
            break
        fi
        if [ -f "$source_file" ] && [ ! -L "$source_file" ]; then
            if cp "$source_file" "$temporary_file"; then
                chmod 0444 "$temporary_file"
                mv -f "$temporary_file" "$target_file"
            fi
        fi
        sleep 2
    done
}

publish_hostname &
publisher_pid=$!

stop_tor() {
    kill -TERM "$tor_pid" 2>/dev/null || true
    kill -TERM "$publisher_pid" 2>/dev/null || true
    wait "$tor_pid" 2>/dev/null || true
    wait "$publisher_pid" 2>/dev/null || true
    rm -f /run/iao-onion/hostname /run/iao-onion/hostname.tmp
    exit 0
}

trap stop_tor INT TERM

wait "$tor_pid"
tor_status=$?
kill -TERM "$publisher_pid" 2>/dev/null || true
wait "$publisher_pid" 2>/dev/null || true
rm -f /run/iao-onion/hostname /run/iao-onion/hostname.tmp
exit "$tor_status"
