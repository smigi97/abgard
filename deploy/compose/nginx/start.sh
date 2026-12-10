#!/bin/sh
# Writes the abgard auth header from the secret, starts nginx, and reloads it
# when abgard rewrites the deny file (abgard itself cannot signal nginx).
set -eu
umask 077
printf 'proxy_set_header Authorization "Bearer %s";\n' "$(cat /run/secrets/abgard_token_nginx)" > /tmp/abgard-auth-header.conf
chown nginx /tmp/abgard-auth-header.conf 2>/dev/null || true
chmod 0444 /tmp/abgard-auth-header.conf

nginx -g 'daemon off;' &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid"; exit 0' TERM INT

last=""
while kill -0 "$pid" 2>/dev/null; do
    cur=$(cat /etc/nginx/abgard/*.conf 2>/dev/null | md5sum | cut -d' ' -f1)
    if [ "$cur" != "$last" ]; then
        if [ -n "$last" ]; then
            if nginx -t -q; then nginx -s reload; else echo "abgard deny file rejected by nginx -t; keeping old config" >&2; fi
        fi
        last=$cur
    fi
    sleep 2
done
wait "$pid"
