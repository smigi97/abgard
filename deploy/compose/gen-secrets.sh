#!/bin/sh
# Generates random secrets for the example stack into ./secrets.
# The directory is 0700 so other host users cannot read it; the files are
# 0644 so the non-root containers can read their bind-mounted copies.
set -eu
cd "$(dirname "$0")"
mkdir -p secrets
chmod 700 secrets
rnd() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }
for f in pepper source_shop token_nginx token_app token_ops token_prometheus pg_owner_password pg_app_password redis_password; do
    [ -s "secrets/$f" ] || rnd > "secrets/$f"
done
printf 'postgres://abgard_app:%s@postgres:5432/abgard?sslmode=disable' "$(cat secrets/pg_app_password)" > secrets/pg_dsn
printf 'postgres://abgard_owner:%s@postgres:5432/abgard?sslmode=disable' "$(cat secrets/pg_owner_password)" > secrets/pg_migrate_dsn
chmod 644 secrets/*
echo "secrets written to $(pwd)/secrets"
