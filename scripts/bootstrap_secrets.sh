#!/usr/bin/env bash
set -euo pipefail

# Generates local development secrets (mode 0400 inside mode 0700 directory)
# and self-signed ECDSA P-256 dev TLS cert/key for Caddy.
# Never prints secret material. Safe/idempotent unless --force is supplied.

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--force]" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${SECRETS_DIR:-${ROOT_DIR}/secrets}"
PGDATA_DIR="${PGDATA_DIR:-${ROOT_DIR}/pgdata}"
REDISDATA_DIR="${REDISDATA_DIR:-${ROOT_DIR}/redisdata}"
EVIDENCE_DIR="${EVIDENCE_DIR:-${ROOT_DIR}/evidence}"

umask 077
mkdir -p "${SECRETS_DIR}" "${PGDATA_DIR}" "${REDISDATA_DIR}" "${EVIDENCE_DIR}"
chmod 700 "${SECRETS_DIR}" "${PGDATA_DIR}" "${REDISDATA_DIR}" "${EVIDENCE_DIR}"

write_b64_secret() {
  local name="$1"
  local path="${SECRETS_DIR}/${name}"
  if [[ -f "${path}" && "${FORCE}" -eq 0 ]]; then
    chmod 400 "${path}"
    return 0
  fi
  rm -f "${path}"
  openssl rand -base64 32 | tr -d '\r\n' > "${path}"
  chmod 400 "${path}"
}

write_hex_password() {
  local name="$1"
  local path="${SECRETS_DIR}/${name}"
  if [[ -f "${path}" && "${FORCE}" -eq 0 ]]; then
    chmod 400 "${path}"
    return 0
  fi
  rm -f "${path}"
  openssl rand -hex 32 | tr -d '\r\n' > "${path}"
  chmod 400 "${path}"
}

write_b64_secret "kek"
write_b64_secret "audit_hmac_key"
write_b64_secret "session_hash_salt"

write_hex_password "pg_superuser_password"
write_hex_password "pg_migrator_password"
write_hex_password "pg_app_rw_password"
write_hex_password "pg_audit_append_password"
write_hex_password "redis_password"

CERT_PATH="${SECRETS_DIR}/dev_tls_cert.pem"
KEY_PATH="${SECRETS_DIR}/dev_tls_key.pem"
if [[ ! -f "${CERT_PATH}" || ! -f "${KEY_PATH}" || "${FORCE}" -eq 1 ]]; then
  rm -f "${CERT_PATH}" "${KEY_PATH}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 30 \
    -subj "/CN=localhost/O=BreachLab Local Dev" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "${KEY_PATH}" \
    -out "${CERT_PATH}" >/dev/null 2>&1
  chmod 400 "${KEY_PATH}" "${CERT_PATH}"
else
  chmod 400 "${KEY_PATH}" "${CERT_PATH}"
fi

echo "Secrets initialized in ${SECRETS_DIR} (0700 dir, 0400 files)."
echo "Runtime data directories ready: ${PGDATA_DIR}, ${REDISDATA_DIR}, ${EVIDENCE_DIR} (0700)."
