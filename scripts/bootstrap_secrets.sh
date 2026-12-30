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
HISTORY_DIR="${HISTORY_DIR:-${ROOT_DIR}/history}"

umask 077
mkdir -p "${SECRETS_DIR}" "${PGDATA_DIR}" "${REDISDATA_DIR}" "${EVIDENCE_DIR}" "${HISTORY_DIR}"
chmod 700 "${SECRETS_DIR}" "${PGDATA_DIR}" "${REDISDATA_DIR}" "${EVIDENCE_DIR}" "${HISTORY_DIR}"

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
write_b64_secret "proxy_control_token"

write_hex_password "pg_superuser_password"
write_hex_password "pg_migrator_password"
write_hex_password "pg_app_rw_password"
write_hex_password "pg_audit_append_password"
write_hex_password "redis_password"
write_hex_password "redis_proxy_password"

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

# Dedicated internal mTLS CA + internal_api server cert + proxy client cert (ECDSA P-256).
INTERNAL_CA_CERT="${SECRETS_DIR}/internal_mtls_ca_cert.pem"
INTERNAL_CA_KEY="${SECRETS_DIR}/internal_mtls_ca_key.pem"
INTERNAL_SRV_CERT="${SECRETS_DIR}/internal_api_tls_cert.pem"
INTERNAL_SRV_KEY="${SECRETS_DIR}/internal_api_tls_key.pem"
PROXY_CLI_CERT="${SECRETS_DIR}/proxy_mtls_client_cert.pem"
PROXY_CLI_KEY="${SECRETS_DIR}/proxy_mtls_client_key.pem"

if [[ ! -f "${INTERNAL_CA_CERT}" || ! -f "${INTERNAL_CA_KEY}" || ! -f "${INTERNAL_SRV_CERT}" || ! -f "${INTERNAL_SRV_KEY}" || ! -f "${PROXY_CLI_CERT}" || ! -f "${PROXY_CLI_KEY}" || "${FORCE}" -eq 1 ]]; then
  TMP_TLS_DIR="$(mktemp -d "${SECRETS_DIR}/.tmp_mtls.XXXXXX")"
  trap 'rm -rf "${TMP_TLS_DIR}"' EXIT
  rm -f "${INTERNAL_CA_CERT}" "${INTERNAL_CA_KEY}" "${INTERNAL_SRV_CERT}" "${INTERNAL_SRV_KEY}" "${PROXY_CLI_CERT}" "${PROXY_CLI_KEY}"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 365 \
    -subj "/CN=BreachLab Internal mTLS CA/O=BreachLab" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout "${INTERNAL_CA_KEY}" \
    -out "${INTERNAL_CA_CERT}" >/dev/null 2>&1

  cat > "${TMP_TLS_DIR}/srv.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:internal-api,DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes \
    -subj "/CN=internal-api/O=BreachLab" \
    -keyout "${INTERNAL_SRV_KEY}" \
    -out "${TMP_TLS_DIR}/srv.csr" >/dev/null 2>&1

  openssl x509 -req -in "${TMP_TLS_DIR}/srv.csr" \
    -CA "${INTERNAL_CA_CERT}" -CAkey "${INTERNAL_CA_KEY}" \
    -CAcreateserial -CAserial "${TMP_TLS_DIR}/ca.srl" \
    -out "${INTERNAL_SRV_CERT}" -days 365 -sha256 \
    -extfile "${TMP_TLS_DIR}/srv.ext" >/dev/null 2>&1

  cat > "${TMP_TLS_DIR}/cli.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes \
    -subj "/CN=breachlab-mitmproxy/O=BreachLab" \
    -keyout "${PROXY_CLI_KEY}" \
    -out "${TMP_TLS_DIR}/cli.csr" >/dev/null 2>&1

  openssl x509 -req -in "${TMP_TLS_DIR}/cli.csr" \
    -CA "${INTERNAL_CA_CERT}" -CAkey "${INTERNAL_CA_KEY}" \
    -CAserial "${TMP_TLS_DIR}/ca.srl" \
    -out "${PROXY_CLI_CERT}" -days 365 -sha256 \
    -extfile "${TMP_TLS_DIR}/cli.ext" >/dev/null 2>&1

  chmod 400 "${INTERNAL_CA_CERT}" "${INTERNAL_CA_KEY}" "${INTERNAL_SRV_CERT}" "${INTERNAL_SRV_KEY}" "${PROXY_CLI_CERT}" "${PROXY_CLI_KEY}"
  rm -rf "${TMP_TLS_DIR}"
  trap - EXIT
else
  chmod 400 "${INTERNAL_CA_CERT}" "${INTERNAL_CA_KEY}" "${INTERNAL_SRV_CERT}" "${INTERNAL_SRV_KEY}" "${PROXY_CLI_CERT}" "${PROXY_CLI_KEY}"
fi

echo "Secrets initialized in ${SECRETS_DIR} (0700 dir, 0400 files)."
echo "Runtime data directories ready: ${PGDATA_DIR}, ${REDISDATA_DIR}, ${EVIDENCE_DIR}, ${HISTORY_DIR} (0700)."
