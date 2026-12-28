#!/bin/sh
set -eu

read_secret() {
  path="$1"
  if [ ! -f "$path" ]; then
    echo "Missing required secret file: $path" >&2
    exit 1
  fi
  val="$(tr -d '\r\n' < "$path")"
  if [ "${#val}" -lt 32 ]; then
    echo "Secret file $path is shorter than 32 characters" >&2
    exit 1
  fi
  printf '%s' "$val"
}

MIGRATOR_PW="$(read_secret /run/secrets/pg_migrator_password)"
APP_RW_PW="$(read_secret /run/secrets/pg_app_rw_password)"
AUDIT_APPEND_PW="$(read_secret /run/secrets/pg_audit_append_password)"

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v db_name="$POSTGRES_DB" \
  -v migrator_pw="$MIGRATOR_PW" \
  -v app_rw_pw="$APP_RW_PW" \
  -v audit_append_pw="$AUDIT_APPEND_PW" <<'EOSQL'
SET password_encryption = 'scram-sha-256';

-- Non-login role that owns audit_chain_head and SECURITY DEFINER global
-- audit append/verify functions (can cross RLS for chain integrity only).
CREATE ROLE audit_chain_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT BYPASSRLS;

CREATE ROLE migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD :'migrator_pw';
CREATE ROLE app_rw LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD :'app_rw_pw';
CREATE ROLE audit_append LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD :'audit_append_pw';

-- Allow migrator to SET ROLE audit_chain_owner only when creating Task 2 audit objects.
GRANT audit_chain_owner TO migrator WITH INHERIT FALSE, SET TRUE;

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE :"db_name" TO migrator, app_rw, audit_append;
GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner;
GRANT USAGE ON SCHEMA public TO app_rw, audit_append;
EOSQL
