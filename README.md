# BreachLab

BreachLab is a web-based vulnerability assessment and penetration testing (VAPT) platform designed around fail-closed security.

> **Current status:** Phase 1 complete (foundation, auth/mandatory MFA, hardened sessions, RBAC & project isolation, target scope & pass-through, authorization records & encrypted evidence, shared `egress_guard` library, append-only hash-chained audit log, and Phase 1 React UI). Phase 2+ (proxy runtime, Repeater, history, scanners) are not built yet.

## Prerequisites

- Linux/macOS with Docker Engine and Docker Compose v2
- `openssl` (for generating local development secrets and TLS cert/key)
- `python3` (for running repository test suites)
- Optional (frontend dev / tests): Node.js 22+, `npm`, and Google Chrome (for Playwright E2E)

## Architecture Summary

- `reverse_proxy` (Caddy, TLS 1.2+/1.3) is the **only** service publishing a host port (`127.0.0.1:${EDGE_HTTPS_PORT:-443}:8443`) and attached to `edge_net`.
- `frontend`, `backend`, `worker`, `postgres`, and `redis` run on `internal: true` networks only (`backend` has no internet egress).
- All containers run non-root (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, with CPU/memory/PID limits and digest-pinned upstream images.
- Outbound target-egress enforcement lives solely in `packages/egress_guard` (enforced by AST import guard in CI/tests).

## Fresh Setup (Local / Dev)

### 1. Configure non-secret environment values

Copy `.env.example` to `.env` (gitignored) and adjust ports/origins if `443` is already in use:

```bash
cp .env.example .env
```

For example, if running on port `19443`:

```bash
EDGE_HTTPS_PORT=19443
ALLOWED_ORIGINS=https://localhost:19443,https://127.0.0.1:19443
```

If running a **second** BreachLab stack simultaneously on the same Docker host, also choose:
- a distinct Compose project name (`-p breachlab_alt` or `COMPOSE_PROJECT_NAME=breachlab_alt`),
- distinct host directories (`SECRETS_DIR`, `PGDATA_DIR`, `REDISDATA_DIR`, `EVIDENCE_DIR`),
- a distinct `EDGE_HTTPS_PORT` and matching `ALLOWED_ORIGINS`, and
- non-overlapping subnets (`EDGE_SUBNET`, `PROXY_INTERNAL_SUBNET`, `APP_INTERNAL_SUBNET`, `DATA_SUBNET`), updating `PLATFORM_RESERVED_CIDRS` to match.

### 2. Bootstrap secrets and runtime directories

```bash
./scripts/bootstrap_secrets.sh
```

This idempotently creates mode-`0700` directories (`secrets/`, `pgdata/`, `redisdata/`, `evidence/`), mode-`0400` 256-bit keys/passwords (KEK, audit HMAC key, session hash salt, DB role passwords, Redis ACL password), and a 30-day self-signed ECDSA P-256 dev TLS certificate/key without printing secret material. Pass `--force` to regenerate.

*(If overriding `SECRETS_DIR`, `PGDATA_DIR`, `REDISDATA_DIR`, or `EVIDENCE_DIR`, export those variables before running `./scripts/bootstrap_secrets.sh`.)*

### 3. Build images, start database/Redis, and run migrations

```bash
docker compose build
docker compose up -d --wait postgres redis
docker compose --profile migrate run --rm migrator
```

`migrator` runs Alembic migrations `0001`–`0010` over `data_net` using the dedicated `migrator` role and exits.

### 4. Start the full stack

```bash
docker compose up -d --wait
```

Verify health over HTTPS using the generated dev certificate:

```bash
curl -sS --cacert "${SECRETS_DIR:-./secrets}/dev_tls_cert.pem" \
  --resolve "localhost:${EDGE_HTTPS_PORT:-443}:127.0.0.1" \
  "https://localhost:${EDGE_HTTPS_PORT:-443}/api/v1/health"
```

Expected response:

```json
{"status":"ok","checks":{"database":"ok","redis":"ok"}}
```

### 5. Create the first Admin account (console-only)

There is **no default Admin password**. Create the initial Admin from the console:

```bash
docker compose exec backend python -m app.cli.create_admin --email admin@example.local
```

You will be prompted securely for a password (12–128 characters). For automation, pipe via `--password-stdin` (there is intentionally no `--password` CLI flag). The command refuses to run if an active Admin already exists.

### 6. Open BreachLab and enroll mandatory MFA

1. Browse to `https://127.0.0.1:${EDGE_HTTPS_PORT:-443}` (or `https://localhost:${EDGE_HTTPS_PORT:-443}`).
2. Accept the local self-signed dev TLS certificate warning (or trust `secrets/dev_tls_cert.pem` in your browser/OS).
3. Sign in with the Admin email and password.
4. Scan the **locally rendered SVG QR code** (no external QR service is used) or enter the Base32 secret manually in your authenticator app, confirm a 6-digit TOTP code, and save the **10 single-use recovery codes** (displayed once).

### Offline Admin MFA Reset (Break-Glass CLI)

If the sole active Admin loses MFA and recovery codes (or 2+ active Admins are simultaneously locked out), run the console-only CLI via the `audit_append` role (never exposed over HTTP/UI/Redis). Supplying `--break-glass` is mandatory when 2 or more active Admins exist:

```bash
docker compose run --rm --no-deps --user 1000:1000 \
  -e BREACHLAB_ROLE=cli -e POSTGRES_USER=audit_append \
  backend python -m app.cli.offline_mfa_reset \
  --email admin@example.local --reason "INC-101 lost device"
```

Add `--break-glass` only when 2+ active Admins are locked out; the action writes a non-suppressible `auth.offline_mfa_reset` audit event with `break_glass: true` and rolls back if auditing fails.

## Audit Checkpoint Export (Operational Note)

`backend/app/workers/audit_checkpoint_exporter.py` supports periodic HMAC-signed JSONL checkpoint exports when `AUDIT_CHECKPOINT_EXPORT_DIR` is set (unset/disabled by default in `compose.yaml`). A local `O_APPEND` file on a mutable filesystem is **not** WORM storage; point it to external immutable/Object-Lock storage outside the PostgreSQL host/container to protect against tail truncation/snapshot rollback.

## Running Tests

Backend integration tests use isolated temporary databases (`breachlab_*_test`) and never modify data in the primary `breachlab` database.

```bash
# Static import guard (bans raw HTTP/WS/socket imports outside packages/egress_guard)
python3 -m unittest backend/tests/static/test_import_guard.py

# egress_guard offline unit + fuzz + H2 + security-review suites
docker run --rm --network none -v "$PWD:/work:ro" -w /work --entrypoint python \
  breachlab-backend:phase1-task1 -m unittest \
  packages/egress_guard/tests/test_canonicalize.py \
  packages/egress_guard/tests/test_ip_policy.py \
  packages/egress_guard/tests/test_dns_scope_state.py \
  packages/egress_guard/tests/test_h2_protocol.py \
  packages/egress_guard/tests/test_security_review_gaps.py \
  packages/egress_guard/tests/test_rereview_findings.py \
  packages/egress_guard/tests/test_rereview_root_causes.py \
  packages/egress_guard/tests/test_rereview_variant_findings.py \
  packages/egress_guard/tests/test_subset_classifier.py \
  packages/egress_guard/tests/test_public_suffix.py

# egress_guard isolated lab + real Caddy HTTP/2 integration suite
python3 -m unittest packages/egress_guard/tests/test_lab_integration.py

# Backend unit tests (offline)
docker run --rm --network none -v "$PWD:/work:ro" -w /work/backend -e PYTHONPATH=/work/backend \
  --entrypoint python breachlab-backend:phase1-task1 -m unittest \
  tests/unit/test_crypto.py \
  tests/unit/test_audit_service.py \
  tests/unit/test_sessions_errors.py \
  tests/unit/test_totp.py \
  tests/unit/test_session_csrf_derivation.py

# Infra & config tests (set EDGE_HTTPS_PORT to match your running stack)
EDGE_HTTPS_PORT="${EDGE_HTTPS_PORT:-443}" python3 -m unittest discover -s tests/infra -p 'test_*.py'

# Backend DB/API/WS/CLI integration suites
python3 -m unittest \
  backend/tests/integration/test_db_security.py \
  backend/tests/integration/test_audit_service_db.py \
  backend/tests/integration/test_sessions_ws.py \
  backend/tests/integration/test_auth_mfa.py \
  backend/tests/integration/test_admin_and_offline_cli.py \
  backend/tests/integration/test_projects_rbac_legal_hold.py \
  backend/tests/integration/test_proxy_creds_and_kill_switch.py \
  backend/tests/integration/test_audit_routes_and_exporter.py \
  backend/tests/integration/test_audit_rereview_findings.py \
  backend/tests/integration/test_scope_lab_passthrough.py \
  backend/tests/integration/test_authorizations_and_evidence.py

# Frontend checks (typecheck, Vitest, production build)
cd frontend && npm ci && npm run typecheck && npx vitest run && npm run build
```

Playwright E2E tests live in `frontend/e2e/` and run against an isolated temporary database (`E2E_DB`), never the primary database:

```bash
cd frontend && E2E_BASE_URL="https://127.0.0.1:${EDGE_HTTPS_PORT:-443}" E2E_DB=breachlab_e2e npx playwright test
```

## Security Hygiene

Never commit `.env`, `secrets/`, `pgdata/`, `redisdata/`, `evidence/`, keys, certificates, database files, or captured traffic.
