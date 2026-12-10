#!/bin/sh
# Creates the application role. Runs once, when the data volume is empty.
# abgard_owner (POSTGRES_USER) owns the schema and runs migrations;
# abgard_app is what the service uses: data access only, no DDL.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set app_pw `cat /run/secrets/pg_app_password`
CREATE ROLE abgard_app LOGIN PASSWORD :'app_pw';
REVOKE ALL ON DATABASE abgard FROM PUBLIC;
GRANT CONNECT ON DATABASE abgard TO abgard_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO abgard_app;
ALTER DEFAULT PRIVILEGES FOR ROLE abgard_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO abgard_app;
ALTER DEFAULT PRIVILEGES FOR ROLE abgard_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO abgard_app;
SQL
