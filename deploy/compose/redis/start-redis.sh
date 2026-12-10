#!/bin/sh
# Starts Redis with an ACL file built from the secret, so the password never
# appears in the process list. "healthcheck" pings as the abgard user.
set -eu
if [ "${1:-}" = "healthcheck" ]; then
    REDISCLI_AUTH="$(cat /run/secrets/redis_password)" redis-cli --no-auth-warning --user abgard ping | grep -q PONG
    exit $?
fi
umask 077
printf 'user default off\nuser abgard on >%s ~ag:* resetchannels +@all -@dangerous\n' \
    "$(cat /run/secrets/redis_password)" > /tmp/users.acl
exec redis-server --aclfile /tmp/users.acl --save '' --appendonly no
