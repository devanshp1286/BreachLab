# BreachLab — Phase 1 Implementation Plan

> **Scope:** Strictly **Phase 1 — Foundation, Access Control, Scope, Authorization & Audit** ([SPEC.md](file:///home/mantra/Documents/BreachLab/SPEC.md)). No Phase 2–8 features or placeholder UI buttons.
> **Status:** Approved with user modifications 1–5 below.

---

## Approved Modifications & Resolutions

### User-Mandated Changes
1. **`backend` on internal networks only; only `reverse_proxy` publishes a port:**
   - Added dedicated `proxy_internal_net` (`internal: true`) connecting `reverse_proxy`, `frontend`, and `backend`.
   - Only `reverse_proxy` attaches to `edge_net` and publishes `127.0.0.1:${EDGE_HTTPS_PORT:-443}:8443` (default `443`; configurable via `EDGE_HTTPS_PORT` if host `443` is occupied).
   - `frontend`, `backend`, `worker`, `redis`, and `postgres` sit exclusively on `internal: true` networks with zero published host ports and zero internet egress.
   - Automated test proves `backend` cannot reach the internet (DNS & raw TCP) and Docker Compose inspection proves only `reverse_proxy` publishes a port and attaches to a non-internal network.
2. **Global audit chain append & verification across RLS without cross-project reads:**
   - Dedicated `NOLOGIN` PostgreSQL role `audit_chain_owner` with `BYPASSRLS` owns a single-row `audit_chain_head` table (`last_seq_no`, `last_event_hash`) plus the internal hash helper `_compute_audit_event_hash(...)` and two `SECURITY DEFINER` functions (`SET search_path = pg_catalog, pg_temp`, all objects explicitly schema-qualified under `public.*` / `pg_catalog.*`, `EXECUTE` revoked from `PUBLIC`):
     - `public.append_audit_event(...)`: acquires `pg_catalog.pg_advisory_xact_lock`, computes monotonic `seq_no` and `prev_hash` from `public.audit_chain_head`, inserts into `public.audit_events`, and updates `public.audit_chain_head` atomically inside the caller's transaction.
     - `public.verify_audit_chain()`: scans all `public.audit_events` rows across all projects in `seq_no` order despite RLS and returns integrity status plus the first offending `seq_no` if tampered/missing.
   - Neither `app_rw` nor `audit_append` has `BYPASSRLS`, `UPDATE`, `DELETE`, or `TRUNCATE` on `audit_events` (or `EXECUTE` on `_compute_audit_event_hash`, or access to `audit_chain_head`). Direct `INSERT` on `public.audit_events` is denied by RLS policy `WITH CHECK (false)`. Direct `SELECT` on `audit_events` remains strictly governed by `FORCE RLS` (`Admin`/`Auditor` = all rows; `Project Owner` = own `project_id` rows only; `Tester`/`Viewer`/unset = 0 rows).
   - Verified by multi-project tests (`project_a`, `project_b`, global events) and temporary/look-alike schema hijack tests.
3. **Build order (`egress_guard` before scope & authorizations; proxy credentials after projects):**
   - `packages/egress_guard` + AST import guard + negative security tests (Task 9) are built **before** Target Scope/Lab Targets/Pass-Through (Task 10) and Authorizations (Task 11).
   - Proxy credential issuance/revocation is placed in Task 8, **after** Projects & Memberships (Task 7).
4. **No CSRF token in WebSocket query string:**
   - `/ws` upgrade checks session cookie + strict `Origin` header on the HTTP upgrade handshake.
   - **Query-string CSRF tokens (`?csrf=`, `?csrf_token=`, `?token=`) are strictly forbidden and rejected.**
   - Client transmits `X-CSRF-Token` strictly in the **first WebSocket JSON frame** (`{"action":"auth","csrf_token":"..."}`) within a `5 s` deadline before any subscription or message is accepted (closing `4403` on missing/invalid token or timeout).
5. **URL userinfo bypass test:**
   - `egress_guard` tests explicitly include userinfo bypass payloads placing an allowed host before `@` and another host after `@` (e.g., `https://allowed.example.com@evil.example/`, `https://allowed.example.com:443@169.254.169.254/`, `https://allowed.example.com%40evil.example/`, `ws://allowed.example.com@127.0.0.1/`), asserting fail-closed rejection prior to DNS/dial.

### Approved Resolutions for `SPEC.md` Contradictions & Oversized Items
- **C1 (`audit_append` vs. atomic rollback):** `app_rw` gets `INSERT`/`SELECT` on `audit_events` (no `UPDATE`/`DELETE`/`TRUNCATE`) and calls `append_audit_event(...)` inside the same DB transaction so audit failures roll back mutations atomically; `audit_append` serves the offline CLI and non-transactional audit writers.
- **C2 (Kill-switch & budget hooks in Phase 1):** Build `kill_switch_state` table + minimal API/Redis hooks and fail-closed `state_provider` budget hook in Phase 1; defer the always-visible Stop-All UI button, full rate/byte meters, and `mitmproxy` runtime to Phase 2.
- **C3 (Pass-through & proxy credentials):** Build and test data models, policy evaluation, blind-tunnel validation, and revocation hooks in Phase 1; end-to-end MITM/history/Repeater verification happens in Phases 2–3.
- **C4 (`scope_hash` on tightening):** Store both immutable `approved_scope_hash` and `effective_scope_hash` on `authorizations`. Strict tightening updates `effective_scope_hash` atomically while preserving `approved_scope_hash`; dynamic checks validate against `effective_scope_hash`.
- **C5 (Dev TLS for `__Host-` cookies):** Run Caddy with a local dev TLS certificate in Compose so `__Host-`, `Secure`, `HttpOnly`, and `SameSite=Lax` cookies behave identically to production.
- **O1 (Scope subset classifier):** Exact provable subset checks for standard cases (exact hosts, anchored wildcards, CIDRs, port sets, path prefixes, added excludes, removed includes/lab targets); complex overlapping diffs return `AMBIGUOUS -> WIDENING` (fail-closed).
- **O2 (`egress_guard` isolation):** Isolated package `packages/egress_guard` with dedicated Task 9 and exhaustive negative security test suite.
- **O3 (Backups & retention purge):** Phase 1 implements `legal_hold` column/API guard plus authz expiry and daily audit verifier jobs; daily encrypted backups and traffic retention purge worker follow once history tables exist in Phase 2.
- **O4 (Timing mitigation test):** Always execute dummy Argon2id on unknown users; test asserts median timing difference `≤ 100 ms` over sampled runs to avoid single-sample CI flake.

---

## 1. Repository Structure & Docker Compose Services

```text
BreachLab/
├── AGENTS.md
├── SPEC.md
├── PLAN.md
├── README.md                          # Updated at end of Phase 1
├── PROGRESS.md                        # Updated after each task/phase
├── .env.example                       # Non-secret defaults / documentation only
├── .gitignore
├── compose.yaml                       # Core Phase 1 stack (reverse_proxy, frontend, backend, postgres, redis, worker)
├── compose.lab.yaml                   # Dev/test overlay: lab_targets_net + Juice Shop + DVWA + test_dns
├── scripts/
│   └── bootstrap_secrets.sh           # Generates 0400 local dev secrets + dev TLS cert (gitignored)
├── docker/
│   ├── caddy/
│   │   ├── Caddyfile                  # TLS 1.2/1.3 edge, security headers, /api & /ws proxy to backend
│   │   └── Frontend.Caddyfile         # Static SPA server for frontend (no egress)
│   ├── postgres/
│   │   └── init-roles.sh              # SCRAM-SHA-256 roles: migrator, app_rw, audit_append, audit_chain_owner
│   └── redis/
│       ├── entrypoint.sh              # Renders mode-0400 ACL file in /tmp from secret file
│       └── users.acl.template         # Least-privilege Redis ACL (default off, dangerous cmds blocked)
├── packages/
│   └── egress_guard/                  # Single shared enforcement package (no DB access)
│       ├── pyproject.toml
│       ├── src/egress_guard/
│       │   ├── __init__.py
│       │   ├── errors.py
│       │   ├── canonicalize.py
│       │   ├── ip_policy.py
│       │   ├── dns_resolver.py
│       │   ├── scope_eval.py
│       │   ├── state_provider.py
│       │   ├── client.py
│       │   └── passthrough.py
│       └── tests/
├── backend/
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/
│   │   ├── env.py
│   │   └── versions/                  # 0001..0008
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py                  # Fail-fast secret/entropy/mode validation
│   │   ├── crypto/
│   │   ├── db/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── api/v1/
│   │   ├── storage/
│   │   ├── workers/
│   │   └── cli/
│   │       └── offline_mfa_reset.py   # Console-only break-glass CLI (never imported by API/UI)
│   ├── worker_main.py
│   └── tests/
│       ├── unit/
│       ├── integration/
│       ├── security/
│       └── static/
│           └── test_import_guard.py   # AST check banning raw outbound HTTP/WS libs outside egress_guard
├── frontend/
│   ├── Dockerfile
│   ├── static/                        # Task 1 minimal health shell (no placeholder buttons)
│   └── ...                            # Expanded to React/TS/Vite/Tailwind in Task 12
└── tests/
    └── infra/                         # Task 1 Compose, network-isolation, auth-rejection, config tests
```

### Network Segmentation & Container Hardening
| Service | Networks | Internal Only? | Host Ports | Notes |
| --- | --- | :---: | --- | --- |
| `reverse_proxy` (Caddy) | `edge_net`, `proxy_internal_net` | Edge + Internal | `127.0.0.1:${EDGE_HTTPS_PORT:-443}:8443` | **Only** service publishing a port and attached to `edge_net`; runs `init: true` to reap healthcheck `ssl_client` children |
| `frontend` (Caddy static) | `proxy_internal_net` | **Yes** | None | Static UI only; zero egress |
| `backend` (FastAPI) | `proxy_internal_net`, `app_internal_net`, `data_net` | **Yes** | None | **Internal networks only; zero internet egress** |
| `worker` | `app_internal_net`, `data_net` | **Yes** | None | Authz expiry & daily audit verifier |
| `redis` (Redis 7) | `app_internal_net` | **Yes** | None | ACL + password; dangerous commands disabled |
| `postgres` (PostgreSQL 16) | `data_net` | **Yes** | None | `SCRAM-SHA-256`; least-privilege roles; `FORCE RLS` |
| `lab_juice_shop` *(lab overlay)* | `lab_targets_net` | **Yes** | None | Test-only OWASP Juice Shop |
| `lab_dvwa` *(lab overlay)* | `lab_targets_net` | **Yes** | None | Test-only DVWA |
| `test_dns` *(test profile)* | `lab_targets_net` | **Yes** | None | Controlled DNS for rebinding/TTL tests |

All containers run as non-root UID/GID (`1000:1000`), `read_only: true` root filesystem with size-capped `tmpfs`, `cap_drop: [ALL]`, `no-new-privileges: true`, CPU/memory/PID limits, pinned image tags, zero `/var/run/docker.sock` mounts, and `0400` secret mounts.

---

## 2. Data Model, Migrations & API Contracts

### Database Roles & Audit Chain Isolation
- `migrator`: DDL owner used exclusively by Alembic.
- `app_rw`: DML on app tables; `INSERT`/`SELECT` only on `audit_events` (no `UPDATE`/`DELETE`/`TRUNCATE`, no `BYPASSRLS`); `EXECUTE` on `append_audit_event(...)` and `verify_audit_chain()` (latter gated to `Admin`/`Auditor` by API RBAC).
- `audit_append`: `INSERT`/`SELECT` only on `audit_events` (no `BYPASSRLS`); `EXECUTE` on `append_audit_event(...)` and `verify_audit_chain()`; used by offline CLI and standalone audit writers.
- `audit_chain_owner`: `NOLOGIN`, `BYPASSRLS`, owns `public.audit_chain_head` (1 row, no project payload), internal `public._compute_audit_event_hash(...)`, and `SECURITY DEFINER` functions `public.append_audit_event(...)` and `public.verify_audit_chain()` with `SET search_path = pg_catalog, pg_temp`, all objects schema-qualified (`pg_catalog.*` / `public.*`), and `EXECUTE` revoked from `PUBLIC`. Has `SELECT`/`INSERT` (never `UPDATE`/`DELETE`/`TRUNCATE`) on `public.audit_events`.
- **RLS:** `FORCE ROW LEVEL SECURITY` on all project-owned tables and `audit_events`. Missing transaction context (`app.current_user_id`, `app.current_project_id`, `app.platform_role`, `app.project_role`) fails closed with 0 rows.

### Alembic Migrations (`0001`–`0009`)
1. `0001_keys_and_users`: `encryption_keys`, `users`, `user_mfa`, `recovery_codes`.
2. `0002_sessions_and_mfa_resets`: `sessions`, `proxy_credentials`, `mfa_reset_requests`.
3. `0003_projects_and_members`: `projects`, `project_members` (+ RLS).
4. `0004_scope_and_passthrough`: `scope_rules`, `passthrough_rules`, `lab_targets` (+ RLS + CIDR/port constraints).
5. `0005_authorizations`: `authorizations` (with immutable `approved_scope_hash` & updatable `effective_scope_hash`), `authorization_evidence` (+ RLS + immutability trigger).
6. `0006_kill_switch_and_budgets`: `kill_switch_state`, `budget_configs`.
7. `0007_audit_events`: `audit_events`, `audit_chain_head`, `audit_checkpoints`, unconditional `UPDATE`/`DELETE` blocking trigger, `audit_chain_owner` `SECURITY DEFINER` `append_audit_event(...)` and `verify_audit_chain()`.
8. `0008_rls_grants_and_hardening`: Least-privilege `GRANT`/`REVOKE`, `ENABLE` + `FORCE ROW LEVEL SECURITY`, revoke `PUBLIC` defaults.
9. `0009_audit_append_delete_select`: Column-level `GRANT SELECT (user_id)` on `public.user_mfa` and `public.recovery_codes` to `audit_append` (required by PostgreSQL for `DELETE ... WHERE user_id = ...` while keeping `encrypted_totp_secret` and `code_hash` unreadable).

### API Contracts (`/api/v1`)
All errors return `ErrorResponse { error_code, message, request_id, retryable, retry_after_seconds?, details? }`. State-changing HTTP requests require `X-CSRF-Token` + strict `Origin`/`Referer`. Cross-project IDs return `404`. `STEP_UP` requires `now_utc - session.step_up_at <= 10 min` (`403 STEP_UP_REQUIRED`).

- **Health (Task 1):** `GET /api/v1/health` (public, returns generic `{ status, db, redis }` with `200`/`503` — zero topology/secrets/stack traces).
- **Auth, Sessions & Profile:** `POST /auth/login`, `POST /auth/mfa/enroll/begin`, `POST /auth/mfa/enroll/confirm`, `POST /auth/mfa/verify`, `POST /auth/step-up`, `POST /auth/logout`, `POST /auth/password/change` (`STEP_UP`), `POST /auth/recovery-codes/regenerate` (`STEP_UP`), `GET /me`, `GET /me/sessions`, `DELETE /me/sessions/{id}`, `POST /me/sessions/revoke-all`.
- **Admin & Audit:** `GET /admin/users` (`Admin`), `POST /admin/users` (`Admin`+`STEP_UP`), `PATCH /admin/users/{id}` (`Admin`+`STEP_UP`), `DELETE /admin/users/{id}/sessions` (`Admin`+`STEP_UP`), `POST /admin/users/{id}/mfa-reset` (`Admin`+`STEP_UP`), `GET /admin/mfa-reset-requests` (`Admin`), `POST /admin/mfa-reset-requests/{id}/approve|reject` (`Admin` ≠ requester + `STEP_UP`), `GET /admin/lab-targets` (`Admin`), `POST|PATCH|DELETE /projects/{id}/lab-targets[/{tid}]` (`Admin`+`STEP_UP`), `POST /projects/{id}/legal-hold` (`Admin`+`STEP_UP`), `GET /audit/events` (`Admin`, `Auditor`), `GET /audit/verify` (`Admin`, `Auditor`), `POST /audit/export` (`Admin`/`Auditor`+`STEP_UP`).
- **Projects, Proxy Creds & Kill Switch:** `GET /projects` (member/`Admin`/`Auditor` metadata), `POST /projects` (`Admin`), `GET /projects/{id}` (member/`Admin`/`Auditor` metadata), `PATCH /projects/{id}` (`Admin`/`Project Owner`), `POST /projects/{id}/archive` & `DELETE /projects/{id}` (`Admin`/`Project Owner`+`STEP_UP`, `423` under legal hold), `GET|POST|PATCH|DELETE /projects/{id}/members[/{uid}]` (`Admin`/`Project Owner` write; member/`Admin` read), `POST /projects/{id}/proxy-credentials` (`Admin`/`Project Owner`/`Tester`), `POST /projects/{id}/stop-all` (`Admin`/`Project Owner`/`Tester`), `POST /projects/{id}/resume` (`Admin`/`Project Owner`+`STEP_UP`), `POST /admin/stop-all` & `POST /admin/resume` (`Admin`; `STEP_UP` for resume).
- **Scope, Pass-Through, Authorizations & Project Audit:** `GET /projects/{id}/scope` (member/`Admin`), `PUT /projects/{id}/scope` & `POST /projects/{id}/scope/preview-diff` (`Admin`/`Project Owner`), `GET /projects/{id}/passthrough` (member/`Admin`), `PUT /projects/{id}/passthrough` (`Admin`/`Project Owner`+`STEP_UP`), `GET /projects/{id}/authorizations` (member/`Admin`/`Auditor` metadata), `POST /projects/{id}/authorizations` (`Admin`/`Project Owner`/`Tester`), `POST /projects/{id}/authorizations/{aid}/evidence` (submitter while `pending`), `POST /projects/{id}/authorizations/{aid}/approve|reject|revoke` (`Admin`/`Project Owner`+`STEP_UP`; distinct approver for approve), `GET /projects/{id}/audit/events` (`Admin`/`Project Owner` own project only; `Tester`/`Viewer` `403`).
- **WebSocket (`GET /ws`):** Cookie + strict `Origin` on upgrade. **No CSRF token in query string** (reject any `?csrf=`/`?csrf_token=`/`?token=`). First frame within `5 s` MUST be `{"action":"auth","csrf_token":"..."}` before any `subscribe` command. Unauthorized room closes `4403`. Max `10` conns/user, `30 s` ping, `256 KB` max frame.
- **Offline CLI (no HTTP/UI/Redis surface):** `python -m app.cli.offline_mfa_reset --email|--user-id --reason [--break-glass]`. Allows `≥ 2` active `Admin`s **only** with `--break-glass`, logs `auth.offline_mfa_reset` with `break_glass` bool + `active_admin_count` via `audit_append`, rolls back on audit failure, revokes all sessions/creds/codes, sets re-enroll banner.

---

## 3. UI Screens (Phase 1 Only)

1. Login (`/login`)
2. MFA Challenge (`/mfa/verify`)
3. Mandatory MFA Enrollment (`/mfa/enroll`)
4. Global MFA Step-Up Modal
5. Security & Sessions (`/account/security`)
6. Projects Directory (`/projects`)
7. Project Overview & Members (`/projects/:id`)
8. Target Scope & Pass-Through (`/projects/:id/scope`)
9. Authorizations (`/projects/:id/authorizations`)
10. Project Audit Log (`/projects/:id/audit`)
11. Admin Console (`/admin/users`, `/admin/lab-targets`, `/admin/audit` — `Admin`/`Auditor` scoped)

No Phase 2–8 proxy/Repeater/scanner buttons or mock data.

---

## 4. Phase 1 Threat Model

| Asset | Key Threat | Mitigation |
| --- | --- | --- |
| Credentials & MFA seeds | Brute-force, enumeration, TOTP/code replay, DB leak | Argon2id (`m=64 MiB, t=3, p=1`), dummy hash verify, generic `401`, progressive lockout, `last_used_step` replay block, AES-256-GCM envelope encryption |
| Sessions & WS | Fixation, XSS theft, CSRF, CSWSH, CSRF leak in URL logs | Opaque `≥ 256-bit` SHA-256-hashed sessions, `__Host-`/`HttpOnly`/`Secure`/`SameSite=Lax`, rotation, `X-CSRF-Token` + `Origin`, WS CSRF in first frame only (query params rejected), `≤ 5 s` revocation |
| Backend egress | Compromised API exfiltrating data / SSRF | `backend` attached exclusively to `internal: true` networks; zero published ports; proven by automated egress test |
| Project & RBAC boundary | IDOR, privilege escalation, cross-project audit leak | Service-layer RBAC + PostgreSQL `FORCE RLS` + `404` cross-project + namespaced Redis/WS + multi-project RLS audit tests |
| Scope & SSRF / DNS rebinding | Parser confusion, userinfo bypass (`allowed@evil`), redirects, DNS rebinding, IPv6-mapped metadata | Shared `egress_guard` + AST import guard; strict canonicalization rejecting userinfo; IPv6 unwrapping; hard-locked `NEVER` ranges; CNAME-bounded DNS + IP pinning + `60 s` re-validation; hop-by-hop redirects; fail-closed |
| Audit log | Tampering, deletion, forked chain under RLS | `audit_chain_owner` `SECURITY DEFINER` global append/verify + blocking trigger + advisory lock + transaction rollback + secret scrubber + `60 s` noise aggregation |
| Break-glass CLI | Unauthorized Admin takeover | Console-only, `--break-glass` required for `≥ 2` active Admins, typed confirmation, non-suppressible `auth.offline_mfa_reset` event, rollback on failure |
| Containers / secrets | Lateral movement, leaked secrets | Non-root, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `0400` secrets, fail-fast entropy/mode checks, no docker socket |

---

## 5. Acceptance Criteria Test Mapping (10.1–10.6)

- **10.1 Auth, MFA & Recovery:** Mandatory enrollment gate; `10` hashed single-use recovery codes; TOTP/recovery replay `401` + audit; lockout `5 → 15 min` doubling; median timing variance `≤ 100 ms`; Admin step-up & dual-control reset (self-reset blocked); `≤ 5 s` revocation; offline CLI matrix (1 Admin, `≥ 2` refused without `--break-glass`, `≥ 2` allowed with `--break-glass`, audit rollback).
- **10.2 Sessions:** `≥ 256-bit` SHA-256 hashed tokens; cookie flags; `X-CSRF-Token` + `Origin` (`403 CSRF_INVALID`); **WS query-string CSRF rejected**; first-frame WS CSRF required; rotation; idle/abs/step-up TTLs; 6th session evicts oldest; revoke closes WS `≤ 5 s`.
- **10.3 Roles, Projects & Isolation:** Exhaustive 5-role × endpoint RBAC matrix; `FORCE RLS` 0-row check without context; cross-project `404`; slug `409`/`422`; `200` projects / `50` members caps; **infra test proving `backend` cannot reach the internet and only `reverse_proxy` publishes a port**.
- **10.4 Scope & Authorizations:** Deterministic `scope_hash`; magic-byte/size/count/date/self-approval rejections; widening/ambiguous diff → `invalidated_scope_change` + `≤ 5 s` close; tightening keeps `active` (`approved_scope_hash` unchanged, `effective_scope_hash` updated) + `scope.tightened` + blocks excluded target; expiry/revoke zero grace period.
- **10.5 `egress_guard` & Address Blocking:** AST import guard; **URL userinfo bypass tests** (`https://allowed.example.com@evil.example/`, `https://allowed.example.com:443@169.254.169.254/`, `https://allowed.example.com%40evil.example/`, `ws://allowed.example.com@127.0.0.1/`); traversal/suffix/backslash/CRLF/dual-`Host`/H2 `:authority`/bad-scheme tests; redirect chains & cross-origin header strip; `test_dns` rebinding & pool expiry tests; full blocked IP matrix (IPv4/IPv6/embedded/metadata/platform subnets); lab target tests (reject `NEVER` ranges; Juice Shop allow + `LAB_OVERRIDE`); pass-through blind-tunnel tests; WS per-frame checks; resolver/DB/Redis fail-closed (`503`/`504`).
- **10.6 Audit Log & WebSocket:** DB blocks `UPDATE`/`DELETE`/`TRUNCATE`; **multi-project (`project_a`, `project_b`, global) concurrent append produces unbroken global `seq_no` chain verified across RLS, while `Project Owner` A sees 0 rows from B/global and `Tester`/`Viewer` see 0 rows**; tamper detection reports exact offending `seq_no`; audit-write failure rolls back mutation; `60 s` noise aggregation; `4403` unauthorized WS room; `10` conn/user & `256 KB` frame caps.

---

## 6. Ordered Build Tasks (Each Independently Testable)

1. **Repo skeleton, Docker Compose (internal-only `backend`), secrets bootstrap & fail-fast config** — `compose.yaml`, `compose.lab.yaml`, Caddy dev TLS, `proxy_internal_net`, Postgres role init, Redis ACL, `bootstrap_secrets.sh`, `backend/app/config.py`, minimal `/api/v1/health`, minimal `worker_main.py`, minimal static `frontend`.
   - *Tests:* `docker compose config`, healthy stack boot, wrong DB/Redis auth rejected, `postgres`/`redis`/`backend`/`frontend`/`worker` unpublished, only `reverse_proxy` publishes a port and sits on `edge_net`, **`backend` cannot reach the internet**, config validator rejects missing/weak/world-readable secrets.
2. **Database migrations (`0001`–`0010`), DB roles, `audit_chain_owner`, RLS & crypto module** — Envelope AES-256-GCM, Argon2id, HMAC, Alembic migrations, `FORCE RLS`, `audit_chain_owner` functions, blocking triggers.
3. **Append-only hash-chained audit service & multi-project verifier** — Transactional `append_audit_event(...)`, secret scrubber, `60 s` noise aggregator, HMAC-signed checkpoint helper (`create_signed_checkpoint` / `verify_against_external_checkpoint`), startup/daily worker verifier job, multi-project RLS/tamper/rollback tests. *(HTTP routes `/api/v1/audit/events`, `/api/v1/audit/verify`, `/api/v1/audit/export`, and `/api/v1/projects/{project_id}/audit/events` wired after auth/RBAC middleware in `backend/app/api/v1/audit.py`.)*
   - *Limitation without external checkpoint:* `verify_audit_chain()` detects tail truncation of `audit_events` alone (`CHAIN_HEAD_MISMATCH`), but **cannot** detect a privileged attacker/snapshot rollback that truncates `audit_events` AND rewinds `audit_chain_head` (plus any in-DB checkpoints after `k`). Even with an external HMAC-signed checkpoint, events appended *after* the latest exported checkpoint `seq_no` remain vulnerable to tail truncation until exported to external WORM storage.
4. **Error contract, CSRF, sessions & WebSocket hub** — `ErrorResponse`, opaque SHA-256 sessions, `__Host-` cookies, CSRF/Origin checks, rotation/TTLs/eviction, WS first-frame CSRF auth (query-string CSRF rejected), `4403` rooms, `≤ 5 s` close.
5. **Authentication, mandatory TOTP MFA, recovery codes & lockout** — Timing-mitigated login (strict `Origin`/`Referer` + per-IP Redis rate limit), `enrollment_only`/`mfa_pending` gating, RFC 6238 TOTP (`±1` step) with `FOR UPDATE` atomic replay guard, `10` single-use `≥ 80-bit` hashed recovery codes (warn at `≤ 2`), parallel-safe progressive lockout (`5 → 15 min` doubling to `24 h`), password change, step-up, logout, and console-only first-Admin bootstrap CLI (`app.cli.create_admin`, no default password, refuses if an active Admin already exists).
6. **Admin user management, dual-control MFA reset & offline CLI** — `/admin/users`, `mfa_reset_requests`, `offline_mfa_reset.py` with `--break-glass` logic via `audit_append` (+ migration `0009` column-level `SELECT (user_id)` grant).
7. **Projects, memberships, RBAC matrix & legal hold** — CRUD, slug rules, archive/soft-delete (`confirm_slug` + `423` legal hold), room-scoped WS revocation (`≤ 5 s`), parallel-safe `200`-project / `50`-member caps.
8. **Proxy credentials & kill-switch hooks** — Per-`{user_id, project_id}` single-active revocable proxy credentials (`12 h` cap, hashed, shown once, advisory-locked against races; no proxy runtime) + minimal fail-closed `kill_switch_state` API/Redis hooks.
9. **`packages/egress_guard` + AST import guard + lab/userinfo/rebinding tests**
   - **Part A (completed):** stdlib-only `errors.py`, `canonicalize.py`, `ip_policy.py`, `dns_resolver.py` (injected backend protocol), `scope_eval.py`, `state_provider.py` + table-driven & deterministic fuzz tests (no network client yet).
   - **Part B (completed):** IP-pinned `client.py` (HTTP/1.1 over pinned `h11==0.16.0` with non-reuse on EOF or unclear framing, HTTP/2 over pinned `h2==4.4.1` + `hpack==4.2.0` + `hyperframe==6.2.1`, WebSocket over pinned `wsproto==1.3.2` + `_StrictWsHandshake` enforcing 64 KB header limit and rejecting duplicate/conflicting handshake headers — keeping our own IP-pinned socket dial, TLS verification, atomic concurrency caps across both pooled and freshly dialed connections, abortable dials/handshakes, `recv_text()` live policy checks before reading/returning/sending `Pong`, and `≤ 5 s` live termination watcher including `passthrough_hosts`), `passthrough.py` (blind-tunnel guard, no lab override), AST import guard (`test_import_guard.py`), `test_h2_protocol.py` (Huffman HPACK, oversized headers, header floods, CONTINUATION floods, `RST_STREAM`), and isolated `lab_targets_net` integration tests (`test_lab_integration.py` including a real Caddy `v2.8.4` HTTP/2 server and HTTP/2 fault injection).
10. **Target scope, subset classifier, lab targets & pass-through CRUD (completed)** — Reuses `egress_guard` directly (`compile_scope_rule`, `compute_scope_hash`, `validate_lab_target_entry`, `compile_passthrough_rule`, `evaluate_hostname_blocklist`, and new `classify_scope_change` in `packages/egress_guard/src/egress_guard/subset.py`; no duplicate parser). Includes forward migration `0010_scope_exclude_all_ports.py` (lets `exclude` rules use `ports=[]` for all ports), default-deny root `.dockerignore` for installing `packages/egress_guard` in `backend/Dockerfile`, optimistic locking (`expected_version`), `preview-diff`, widening/ambiguous authorization invalidation, tightening preserving `approved_scope_hash`, `LAB_OVERRIDE` + `NEVER`/platform/transition rejection auditing (`lab_target.rejected`), pass-through validation & `evaluate_passthrough`, and `ws_hub.py` scope/pass-through events (`≤ 5 s` close).
11. **Authorization records & encrypted evidence storage (completed)** — Reuses Task 10 scope snapshot/classifier (`authorizations.py` service/API, `storage/evidence.py`, `workers/authz_expiry.py`) + pinned offline Public Suffix List (`packages/egress_guard/src/egress_guard/data/public_suffix_list.dat`, SHA-256 verified in `public_suffix.py`, blocking `*.co.uk`, `*.github.io`, etc. across scope and pass-through rules). Enforces distinct approver when `≥ 2` eligible approvers exist (default-deny for 1 approver unless `ALLOW_SINGLE_APPROVER_SELF_APPROVAL=true`), strict streaming single-file multipart upload, magic-byte MIME check, UUID-keyed AES-256-GCM encryption (`O_EXCL|O_NOFOLLOW`, orphan cleanup on audit/DB rollback), `authz_expiry` sweep (`1 s` poll), and `≤ 5 s` live termination on revoke/expiry.
12. **Frontend Phase 1 UI (all 11 screens) (completed)** — React/TypeScript/Vite/Tailwind + Vitest + Playwright E2E flow.
    - **Part A (completed):** App shell, `/login`, `/mfa/verify`, `/mfa/enroll` (local pure-SVG QR matrix via `qrcode`, zero external services or `data:` URLs), global native `<dialog>` MFA Step-Up modal, `/account/security`, `/projects`, and `/projects/:id` (overview, members, kill-switch, proxy credentials, settings, legal hold, archive/soft-delete). Strict CSP (`img-src 'self'`, `font-src 'self'`, `object-src 'none'`, zero `'unsafe-inline'`), in-memory CSRF + same-origin `GET /api/v1/auth/session` reload bootstrap (zero `localStorage`/`sessionStorage`), zero raw HTML rendering, zero mock data or Part B placeholders.
    - **Part B (completed):** `/projects/:id/scope` (diff preview, widening/ambiguous invalidation confirmation, optimistic lock conflict reload, `LAB_OVERRIDE` summary, pass-through editor with blind-tunnel warning + step-up), `/projects/:id/authorizations` (submit/prefill, strict single-file `FormData` upload, encrypted download gated by role, approve/reject/revoke with irreversible `≤ 5 s` warnings), `/projects/:id/audit`, and `/admin/*` (`/admin/users` + global Stop-All/Resume + dual-control MFA reset, `/admin/lab-targets` create/edit/revoke with `LAB_OVERRIDE` warnings, `/admin/audit` verify + step-up JSON bundle export). Fixed two-tab reload CSRF invalidation in `backend/app/services/sessions.py` via deterministic HMAC-SHA256 `derive_session_csrf_token(...)` (zero browser storage) and fixed `frontend/src/lib/api.ts` so `401 INVALID_CREDENTIALS` never logs users out during MFA/step-up/password-change retry.
13. **Phase 1 verification pass & docs (completed)** — Updated `test_primary_database_migrated_and_chain_ok` to check `alembic_version == 0010` and `verify_audit_chain() == OK` without assuming zero rows; verified `session_hash_salt` CSRF secret is server-only and never stored in DB/Redis; added single-session revoke Playwright test and fixed `03_scope_page.png` load wait; audited all §10.1–§10.6 acceptance criteria (`met` / `partly met` / `not met` in `PROGRESS.md`); wrote `README.md`, parameterized `EVIDENCE_DIR` + Compose subnets, and verified a clean side-by-side fresh setup (`breachlab_fresh` on port `19543`, `236 passed, 0 failed, 0 skipped`).

### Later Hardening Items (Post-Task / Operational)
- **Scheduled export of signed audit checkpoints (code complete; external immutable storage still required operationally):** `backend/app/workers/audit_checkpoint_exporter.py` and `worker_main.py` export HMAC-signed checkpoints as JSONL lines to `<AUDIT_CHECKPOINT_EXPORT_DIR>/audit_checkpoints.jsonl` via `AppendOnlyFileCheckpointSink` (`O_APPEND`, `O_NOFOLLOW`, `0700` dir / `0600` file, `fsync`). This sink is **disabled by default** in `compose.yaml` (`AUDIT_CHECKPOINT_EXPORT_DIR` unset) and local `O_APPEND` on a mutable filesystem is **not** WORM storage — operators must mount or replicate it to true external immutable/Object-Lock storage outside the PostgreSQL host/container to prevent tampering or deletion by someone with host/root write access.
- **External alerting for audit integrity failures (operational / post-Phase 1):** `audit_verifier.py` and `GET /api/v1/audit/verify` log `CRITICAL` and record `audit.integrity_check_failed` on failure; external webhook/pager/email notification delivery is deferred to deployment/operations integration.

### Deferred to Phase 2 & Phase 3 (Out of Scope for Phase 1)
- **Phase 2 (`mitmproxy` proxy service, history & Organizer):**
  - Blocking live `mitmproxy` proxy traffic immediately on authorization revoke/expiry or scope tightening (`SPEC.md` §10.4; enforced in Phase 1 at `egress_guard`, `ws_hub`, and `authz_expiry`).
  - Pass-through zero-storage proof across proxy history, full-text search index, and Organizer (`SPEC.md` §10.5).
  - Proxy authentication `407` and per-project CA / PAC download runtime checks (`SPEC.md` §10.7).
  - Dynamic runtime discovery of arbitrary host/container IPs (`SPEC.md` §5.3; Phase 1 blocks configured `PLATFORM_SELF_HOSTS` and `PLATFORM_RESERVED_CIDRS` plus all hard-locked `NEVER` ranges).
- **Phase 3 (Manual Testing Workbench — Repeater):**
  - Repeater rejecting pass-through hosts with `403 SCOPE_VIOLATION` (`SPEC.md` §10.5; `EgressGuardClient` itself already blocks pass-through hosts in `test_f17_egress_client_blocks_hosts_on_passthrough_list`).
  - Repeater `120 s` maximum read-timeout mode (`SPEC.md` §10.5).

---

# BreachLab — Phase 2 Implementation Plan

> **Scope:** Strictly **Phase 2 — Scoped Proxy, Per-Project CA, Intercept, Match-and-Replace, History, Redaction, Budgets, Stop-All & Daily Encrypted Backups** ([SPEC.md](file:///home/mantra/Documents/BreachLab/SPEC.md) §3.1, §5.2–5.3, §6.6, §7.1–7.5, §8, §10.7–10.11).
> **Status:** **Approved** with user decisions D1–D5 and requirements 1–4 below.
> **Phase 3 (deferred):** Repeater, Decoder, Comparer, Inspector, Organizer, and traffic/Organizer exports (§7.3).

## Approved Decisions, Additions & Accepted Risks

### Decisions (D1–D5)
- **D1 — Loopback-only proxy listener on `proxy_client_net`:** `mitmproxy` publishes `127.0.0.1:${PROXY_PORT:-8888}:8888` exclusively via a dedicated `proxy_client_net` (never `edge_net`, never `0.0.0.0`). Control-plane endpoints remain strictly on internal `app_internal_net` (zero host ports, zero Caddy route).
- **D2 — Single `mitmproxy` container (accepted risk recorded):** Run `mitmproxy` + `egress_guard` in one isolated container (no `data_net`, no DB creds, no `KEK`/`audit_hmac_key`/`session_hash_salt`, read-only kill-switch Redis ACL, `cap_drop: [ALL]`, `read_only: true`, non-root). **Accepted risk:** a Python code-execution flaw inside `mitmproxy` shares process memory and network namespaces (`egress_net`, `lab_targets_net`, active-project RAM CA keys) with `egress_guard`, though it still cannot touch PostgreSQL, audit logs, session hashes, KEK, or disengage Stop-All. **Fallback trigger:** if Task 0 (the throwaway spike) fails any protocol, streaming, non-blocking, or dial-prevention check, replace this with a separate `egress_executor` container over a restricted internal RPC/Unix socket.
- **D3 — Exports to Phase 3; backups stay in Phase 2:** Traffic/Organizer exports (`SPEC.md` §7.3) move to Phase 3 alongside Organizer. Automated daily encrypted backups (`SPEC.md` §7.5: `24 h` RPO, `4 h` RTO, dedicated `backup_encryption_key` separated from `kek`, SHA-256 checksum, `30 d`/`12 w`/`12 m` retention, safe-restore with Global Stop-All engaged) **stay in Phase 2**.
- **D4 — Block new in-scope traffic at `100%` history capacity:** When a project hits `500,000` items or `10 GB` encrypted and no unpinned, non-Organizer records can be FIFO-deleted (or `legal_hold` blocks deletion), **block new in-scope traffic (`503 HISTORY_CAPACITY_FULL`)** with a persistent warning banner and non-suppressible `history.capture_stopped_capacity` audit event (`SPEC.md` updated). Pass-through tunnels are not stored and continue under pass-through rules.
- **D5 — No WebSocket compression (strip the offer):** Strip `permessage-deflate` from `Sec-WebSocket-Extensions` offers on the handshake (and still fail-closed reject if an upstream attempts to negotiate compression anyway). Eliminates zip-bomb risk without breaking browsers that advertise `permessage-deflate` by default.

### Additional User Requirements (1–4)
1. **Throwaway spike first (`Task 0`):** Prove HTTPS MITM, HTTP/2, WebSocket, pass-through, streaming, no native `mitmproxy` dialing, and non-blocking asyncio event loop **before** writing production Phase 2 code. If any requirement fails, propose a separate egress service.
2. **Encoded traversal payloads without weakening scope:** For security testing of path-traversal targets, normalize the path (resolving dot-segments safely, checking both raw/single-decoded interpretations) against **both** include and exclude rules. **Deny (`403 SCOPE_VIOLATION`) if ambiguous** (e.g., double-encoding `%252e`, mixed encoding escaping an allowed prefix, overlong/invalid UTF-8, or conflicting normalized interpretations). If unambiguously allowed by include rules and not matched by any exclude rule, **transmit the original raw path bytes** so the test payload reaches the target intact.
3. **Safe chunked uploads:** Decode/stream `Transfer-Encoding: chunked` strictly and boundedly (using `h11` framing, rejecting `Content-Length` + `Transfer-Encoding`, invalid chunk sizes/extensions/trailing headers smuggling, enforcing `10 MB` default / `25 MB` max upload ceiling during streaming so memory stays bounded, failing closed on any framing ambiguity).
4. **Gated & audited project CA key release:** `GET /internal/proxy/projects/{id}/ca-material` releases a project's DEK-decrypted CA private key **only** when accompanied by proof of a valid, active, unexpired, non-revoked proxy credential bound to that exact `project_id` (plus active user, session, project, and permitted role), and writes a non-suppressible append-only audit event (`ca.key_released`) — failing closed (`503`) if the audit write fails. Keys stay RAM-only in `mitmproxy` and are evicted on rotation, credential/session revocation, archive/delete, or `15 min` idle.

---

## 1. Three-Layer `egress_guard` Enforcement Inside `mitmproxy`

1. **Layer 1 — `mitmproxy` terminates clients only; `egress_guard` owns every upstream socket:**
   - Config: `connection_strategy=lazy`, `upstream_cert=false` (eliminates pre-check cert-sniffing SSRF), `ssl_insecure=false`, `http2=true`, `websocket=true`, `anticomp=false`, ignore `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, empty `ignore_hosts`/`allow_hosts`.
   - Single audited adapter (`proxy/src/bl_proxy/egress_adapter.py`) overrides `mitmproxy`'s `ConnectionHandler.open_connection` (and server dial path) so any dial without a single-use, in-process `egress_guard` **pinned-dial ticket** raises `RuntimeError` immediately and closes the client socket fail-closed.
   - **HTTP/1.1 & HTTP/2 (MITM'd):** `request` hook executes upstream I/O strictly through `egress_guard` (off the asyncio loop thread via bounded executor / async stream bridge so the event loop never stalls!) and short-circuits `flow.response`. Automatic redirects disabled (`follow_redirects=false`); client receives `3xx` and next request is re-validated.
   - **WebSockets (`ws`/`wss`):** `egress_guard` owns the upstream `GuardedWebSocket` (or ticketed pinned stream), strips `permessage-deflate`, enforces `1 MB` frame cap, re-checks kill-switch/authz/`effective_scope_hash`/pass-through exclusion/Redis budgets on **every outbound frame**, and hard-closes both ends within `≤ 5 s` on Stop-All (`1001`) or revoke/expiry/scope change.
   - **Pass-through (`CONNECT`):** `egress_guard.passthrough.evaluate_passthrough` matches `(host, port)` against `passthrough_rules` with `lab_targets=()` strictly (never honors lab overrides or blocked/metadata/platform IPs). `egress_guard` resolves, pins, dials, wraps in `GuardedPassthroughTunnel`, and hands only the already-connected socket to `mitmproxy`'s blind TCP relay (zero MITM, zero storage, zero Intercept, killed `≤ 5 s` on Stop-All or rule removal).
2. **Layer 2 — Static import guard + fail-closed hooks:** Extend [test_import_guard.py](file:///home/mantra/Documents/BreachLab/backend/tests/static/test_import_guard.py) to scan `proxy/`, banning raw `socket`/`ssl`/`httpx`/`requests`/`urllib3`/`aiohttp`/`httpcore`/`websockets`/`http.client`/`urllib.request`/`asyncio.open_connection` outside `packages/egress_guard` and the allowlisted ticket check in `egress_adapter.py`. All addon hooks catch unhandled exceptions and fail closed (`502`/`503`/close).
3. **Layer 3 — Network segmentation & firewall backstop:** `mitmproxy` attaches only to `proxy_client_net`, `app_internal_net`, `egress_net`, and (lab overlay only) `lab_targets_net` — **never `data_net`**. Production host `iptables`/`nftables` egress policy on `egress_net` blocks RFC 1918, link-local, metadata, `edge_net`, `proxy_internal_net`, `app_internal_net`, and `data_net` (documented & verified in infra tests; never run inside `cap_drop: ALL` containers).

## 2. Phase 1 Seams Fixed in Phase 2
1. Remove `172.30.14.0/24` (`lab_targets_net`) from `PLATFORM_RESERVED_CIDRS` (still blocked by default as RFC 1918; only overridable by explicit Admin per-project `LabTargetEntry` + scope + authz); add `egress_net` (`172.30.15.0/24`) and `mitmproxy`'s own `lab_targets_net` `/32` IP to `PLATFORM_RESERVED_CIDRS`.
2. Upgrade `ProjectPolicySnapshot.passthrough_hosts` → `passthrough_rules: tuple[PassthroughRule, ...]` (host + port precision).
3. Add pluggable Redis-backed atomic budget/concurrency hook and policy-keyed H2 connection pooling in `egress_guard/client.py`, plus streaming request/response support and safe chunked-upload handling.
4. Add `projects.allow_invalid_upstream_tls` (`false` default, `STEP_UP`, audited, visible badge) and `projects.custom_redacted_headers`.
5. Extract shared redaction core from `audit_scrubber.py` into a full-traffic redaction engine (`10 MB`, nested JSON/form/multipart/XML, regex patterns, custom headers, project-salted HMAC-8).

## 3. Ordered Phase 2 Build Tasks (Each Independently Testable)

- **Task 0 — Throwaway `mitmproxy` + `egress_guard` spike (`spikes/phase2_mitmproxy/`) (completed)**
  - Proves on an isolated `--internal` Docker network (`breachlab_p2_spike_net`): (1) HTTPS MITM with dynamic leaf cert, (2) HTTP/2 client↔proxy↔real Caddy H2, (3) WebSocket echo + `permessage-deflate` offer stripped + close propagation, (4) pass-through blind TLS tunnel (client sees target's real cert, zero MITM), (5) streaming large response (`first byte` arrives before upstream finishes sending) and safe chunked upload streaming, (6) hard-blocked native `mitmproxy` dialing (`open_connection` without ticket raises and closes fail-closed; `upstream_cert=False`), and (7) non-blocking asyncio event loop (measured max loop tick lag while slow/streaming upstream requests run concurrently). If any check fails, stop and propose a separate `egress_executor` container.
- **Task 1 — `egress_guard` Phase 2 prep, encoded traversal mode, chunked streaming, dynamic platform discovery & `lab_targets_net` fix (completed)**
  - Fix `PLATFORM_RESERVED_CIDRS` vs `172.30.14.0/24` + add `egress_net` (`172.30.15.0/24`); upgrade `passthrough_rules`; add `/proc`-based self-IP/gateway discovery (zero `docker.sock`) + peer-IP merge; safe encoded-traversal validation (normalized check against include/exclude, deny if ambiguous, forward raw path bytes only if allowed); safe bounded chunked-upload streaming (`10 MB`/`25 MB`); pluggable budget/concurrency hook; policy-keyed H2 connection pooling.
- **Task 2 — Migration `0011` (Phase 2 schema, `FORCE RLS`, grants) + full-traffic redaction engine (completed)**
  - Tables: `project_cas`, `intercept_settings`, `intercept_items`, `match_replace_rules`, `proxy_history`, `proxy_ws_messages`, `project_storage_usage`, plus `projects.allow_invalid_upstream_tls` and `projects.custom_redacted_headers` (primary DB backed up outside repo with `0700`/`0600` perms and restore-verified before migrating `0010` -> `0011`). Shared redaction engine (`audit_scrubber.py` reuses core registry) covering headers, query, JSON, form-urlencoded, multipart, XXE-safe XML, HTML, WS text, regex patterns, custom headers, encoding/nesting-split secrets, and project-salted HMAC-8 — failing closed (no preview/index) on compressed, binary, truncated, oversized, malformed, or DTD/entity-bearing inputs.
- **Task 3 — Redis ACL separation (`breachlab_proxy`), atomic Lua budgets/concurrency & budget API (completed)**
  - Least-privilege Redis ACL (`%R~` read-only kill-switch/`bcfg:*`/`scope_*`/`passthrough_hash`, `%RW~` `budget:*`/`conc:*`, scoped `SUBSCRIBE` only, zero publish/session/admin access; `+time` added on `breachlab_app`); single-round-trip `numkeys=0` Lua budget & crash-safe ZSET concurrency lease scripts implementing exact `SPEC.md` §8.1–8.2 defaults with `lease_heartbeat` keep-alive; `/admin/budgets` and `/projects/{id}/budgets` APIs (Admin + fresh step-up only for writes, audited, rollback on audit failure); live WS `budget.updated`/`budget.exceeded`; `429` + `Retry-After` + `60 s` aggregated `budget.exceeded`; Redis outage/data loss → fail-closed `503`.
- **Task 4 — Per-project CA service, PAC generator & `allow_invalid_upstream_tls` API (completed)**
  - RSA-3072 root (`365 d`), ECDSA P-256 leaf helper (`90 d`, distinct keypair, capped by root expiry), DEK-encrypted private key + project/CA/fingerprint AAD, `.pem`/`.crt`/`.der` download (public cert only, audited), `30 d` expiry warning, serialized generate/rotate + `STEP_UP` rotation + `ca:events`/`ws:revocations` eviction `≤ 5 s`, injection-safe PAC file (scope + excludes + pass-through incl. ports, zero credentials, zero DNS lookups, verified in `node:vm`), and `allow_invalid_upstream_tls` flag (`false` default, `STEP_UP`, audited with `lab_override`, rollback on audit failure).
- **Task 5 — Internal control-plane API (`app_internal_net` only) + gated CA key release (completed)**
  - Separate `internal_api` Compose service/listener (`8001`, `app_internal_net` + `data_net` only, zero `proxy_internal_net`/`edge_net`/host ports, never routed by Caddy, TLS 1.2/1.3 mTLS `CERT_REQUIRED`, `X-BreachLab-Service-Token` with rotation overlap support): proxy auth, policy + platform snapshot, **CA key release gated on valid active proxy credential for that exact `project_id` and audited (`ca.key_released`, rollback/`503` on audit failure)**, encrypted history/WS persistence (`HISTORY_DIR`), intercept queue enqueue/decision, allowlisted audit event submission, abort acks.
- **Task 6 — Isolated `mitmproxy` service & `egress_adapter` (completed; OPEN timing items below NOT MET / NOT PASSED)**
  - **OPEN, NOT PASSED (must be re-tested on a quiet SSD machine before BreachLab is used on any non-lab target; keep tests and limits unchanged):**
    1. **`50 ms` `p95` proxy latency target (`SPEC.md` §10.7, `test_mitmproxy_part_b_and_durability.py::test_04`) — OPEN, NOT PASSED:** `285.27 ms` `p95` on prior run; `2,497.59–3,253.30 ms` under sustained `/dev/sda` `91–96%` host disk saturation. **Root causes:** (a) slow physical host `os.fsync()` (`~41.6 ms` normal, `114–126 ms` median / `503–528 ms` `p95` / `1,857 ms` max during external `/dev/sda` read saturation at `50–65 MB/s`) on synchronous `synchronous_commit=on` pre-forward WAL commits, and (b) row-lock contention on `public.project_storage_usage` (both `begin-batch` and `complete-batch` update the same per-project row across `COMMIT` `fsync()`). Under disk stalls, `bl_proxy` latches `begin_timeout` fail-closed (`503 HISTORY_UNAVAILABLE` / `HISTORY_QUEUE_FULL`, zero unrecorded `200 OK` responses), and `test_04`'s lagged 40-thread generator bursts stale seconds together into Redis buckets (`429` `target_http_conn` / `project_http_conn` / `project_rps` / `project_rpm`). Must be re-tested on a quiet SSD machine (and fixed if still above `50 ms` `p95`) before BreachLab is used on any non-lab target, and before Phase 4.
    2. **Intercept closure latency `6.80 s` (`test_intercept_e2e.py::test_05 (mode='req')`, limit `5 s`) — OPEN, NOT PASSED:** Exceeded the `5 s` limit under `/dev/sda` saturation (while `resp` was `0.0466 s` and `ws` was `-0.0067 s`). Must be re-tested on a quiet SSD machine before BreachLab is used on any non-lab target. Test and `5 s` limit remain unchanged.
    3. **Scope-change closure latency `5.83 s` (`test_mitmproxy_part_b_and_durability.py::test_05`, limit `5 s`) — OPEN, NOT PASSED:** Exceeded the `5 s` limit under `/dev/sda` saturation. Must be re-tested on a quiet SSD machine before BreachLab is used on any non-lab target. Test and `5 s` limit remain unchanged.
    4. **Stop-All closure latency `6.13 s` on lost pub/sub message (`test_mitmproxy_part_b_and_durability.py::test_05`, limit `5 s`) — OPEN, NOT PASSED:** Exceeded the `5 s` limit (`stop_dt=6.1307 s`) during the Task 9 full-suite run when a Stop-All pub/sub message was dropped. Must be re-tested on a quiet SSD machine before BreachLab is used on any non-lab target. Test and `5 s` limit remain unchanged.
  - **Follow-up hardening (unchanged):** tighten `get_intercept_decision`'s `10.0 s` default timeout and switch `_close_io_obj` to `writer.transport.abort()`.
  - **Part A (completed):** Digest-pinned image (non-root, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs`), `proxy_client_net` (`127.0.0.1:${PROXY_PORT:-8888}:8888`), `proxy_control_net`, `egress_net` (+ lab overlay `lab_targets_net`), zero `data_net`. Early-hook entrypoint (`python -m bl_proxy.main`) installs `ConnectionHandler.open_connection`, read-only `CertStore.from_store`, and BreachLab JSON error handlers before `TlsConfig.configure()`. Implements `407` auth (username ignored), HTTP/1.1, HTTPS (RAM-only per-project CA + distinct `ECDSA P-256` `90 d` leaf), and HTTP/2 strictly through `egress_guard`, H2 `:authority`/Host/SNI validation, `CL+TE` rejection, bounded chunked uploads, Stop-All (`≤ 1 s` block new / `≤ 5 s` abort in-flight), permanent regressions for Spike Catches 1–6, and extended static import guard covering `proxy/`.
  - **Part B & durable zero-loss history (completed):**
    - Moved proxy control-plane traffic to dedicated internal `proxy_control_net` (`172.30.17.0/24`, added to `PLATFORM_RESERVED_CIDRS`) so `mitmproxy` cannot reach `backend:8000` (`app_internal_net`).
    - Pre-forward durable two-phase history capture (`POST /internal/v1/history/begin-batch`, `complete-batch`, `ws-messages/batch`), bounded queues with fail-closed `503` on full/unavailable/outage, graceful shutdown drain, zero unrecorded forwarded requests even under `SIGKILL`, and migration `0012` (`public.proxy_history_inline_blobs` with `FORCE RLS`) storing `<= 64 KB` encrypted blobs atomically via Postgres WAL group commit (`> 64 KB` on `HISTORY_STORAGE_DIR` encrypted packs).
    - WebSocket (`ws`/`wss`, `permessage-deflate` offer stripped and `101` extensions killed, `1 MB` frame cap, `30/s` conn / `100/s` project budgets, `50/20/5` WS leases, non-starvation, `≤ 5 s` closure on revoke/scope/Stop-All) and pass-through (`evaluate_passthrough(..., lab_targets=())` with zero test bypass, `TCPLayer(ignore=True)`, private/metadata/loopback/unlisted blocking, `≤ 5 s` termination).
  - **Mandatory Task 6 test requirements (user-mandated):**
    - Every Task 0 spike catch (1–6: `hyperframe==6.1.0` pin compatibility with `mitmproxy==12.3.2`, read-only `mitmproxy-dhparam.pem` / in-memory `CertStore`, H2 `flow.request.authority` mismatch check, immediate dual client+upstream WS socket close, distinct `ECDSA P-256` `90 d` leaf cert + BreachLab JSON `502` replacing HTML/`Server: mitmproxy`, and package-module addon avoiding scriptloader `@dataclass` break) gets a **permanent regression test**.
    - Pass-through is tested **end to end with no test bypass** (zero spike-only IP bypass markers).
    - Many slow requests and open WebSockets up to the configured concurrency caps (`200 HTTP / 50 WS` global, `50 / 20` project, `10 / 5` target) **must not starve** unrelated requests or Stop-All (`≤ 1 s` block new / `≤ 5 s` hard abort).
    - `50` requests per second latency is **measured** and reported (p50/p95/p99 against the `p95 ≤ 50 ms` SLA).
- **Task 7 — Intercept service (HTTP req/resp + WS) & queue API (completed; pre-Task-8 audit done)**
  - `100`/project (hard cap `500`), `120 s` hold timeout → **DROP fail-closed**, encrypted transient store (`24 h` dropped body / `7 d` metadata), full `egress_guard` re-validation on Forward, drain-if-valid on disable, `≤ 5 s` drop on Stop-All, live WS updates. Pre-Task-8 hardening: `scope.py` now publishes `passthrough_updated` strictly after DB commit, `egress_adapter.py` closes transports cross-thread via `loop.call_soon_threadsafe`, `bl_proxy/main.py` configures a `WARNING`-level stderr handler, and Task 7 coverage is split into `17` named backend integration tests + `7` named proxy E2E tests covering HTTP req/resp/WS. Pass-through removal verified 10/10 with pub/sub (`1.2–3.0 ms`) and 10/10 without pub/sub (`1240.2–1560.2 ms`).
- **Task 8 — Match-and-Replace rules (`google-re2` linear-time engine) (pending; deferred after Task 9)**
  - `50`/project, `512` pattern, `4,096` replace, `2 MB` body, RE2 $O(n)$ + `50 ms` cap, before/after intercept, post-rule `egress_guard` re-check, ReDoS rejection/bounding tests.
- **Task 9 — Searchable encrypted history, audited reveal & retention/capacity worker (completed ahead of Task 8)**
  - Migration `0013_history_blob_sha256.py` (`request_sha256`, `response_sha256`, `payload_sha256` for AAD-bound decryption; primary DB backed up outside repo with `0700`/`0600` perms and restore-verified before migrating `0012` -> `0013`), decrypt & safe post-commit pack GC helpers in `backend/app/storage/history.py`, history service/API (`GET /history`, `GET /history/storage`, `GET /history/{id}`, `PATCH /history/{id}`, `POST /history/{id}/reveal`, `DELETE /history/{id}`, `POST /history/bulk-delete`), redacted-only `'simple'` `tsvector` + GIN + cursor pagination (`p95=87.63 ms` @ `100k` rows vs `≤ 500 ms` target), `80%` warn / `95%` FIFO unpinned & non-Organizer / `100%` `503 HISTORY_CAPACITY_FULL` + `history.capture_stopped_capacity` audit (`legal_hold` pause, pass-through unaffected), `history_capacity_updated` proxy sync & `ws_hub.py` alerts, and daily retention purge worker (`90 d` history, `24 h`/`7 d` dropped intercept).
- **Task 10 — Daily encrypted backups & safe-restore script (`SPEC.md` §7.5)**
  - Automated daily encrypted PostgreSQL + encrypted `HISTORY_DIR`/`EVIDENCE_DIR` + key-wrap manifest using dedicated `backup_encryption_key` (separate from `kek`), SHA-256 verification, `30 d`/`12 w`/`12 m` retention policy, restore script that boots with **Global Stop-All engaged**, sessions/proxy creds invalidated, and authorizations re-evaluated against UTC time.
- **Task 11 — Phase 2 Frontend UI + Vitest + Playwright E2E *(user referred to Part A as "Phase 2 Task 10 Part A")***
  - **Part A (completed ahead of Task 8):** Always-visible global/project Stop-All button + `Ctrl+Shift+Esc`/`Cmd+Shift+Esc` + persistent banner; `/projects/:id/proxy` (proxy setup, credentials, per-project CA metadata/generate/rotate/download `.pem`/`.crt`/`.der`, PAC download, `allow_invalid_upstream_tls` step-up flag); `/projects/:id/intercept` (toggle HTTP req/resp/WS intercept, live queue, plain-text inspect/edit, Forward/Drop/Drop-All); `/projects/:id/history` (search/filters/cursor pagination, storage capacity meter & `80%`/`95%`/`100%` banners, plain-text redacted previews, audited single-item reveal auto-re-masking after `60 s`, pin/notes/tags, single & step-up bulk delete with `423` legal hold handling). Real API only; strict CSP; zero raw HTML rendering; `ProjectTabs` hides `Proxy & CA` and `Intercept` from `Viewer` and all proxy tabs from `Auditor`.
  - **Part B (pending):** `/projects/:id/match-replace` (after Task 8), `/admin/budgets` + live budget meters.
- **Task 12 — Phase 2 verification pass & docs**
  - Full Phase 1 + Phase 2 regression suite, §10.7–10.11 acceptance criteria matrix, `README.md`/`PLAN.md`/`PROGRESS.md` updates, isolation and clean-DB verification.

## 4. Phase 2 Threat Model (Key Risks & Controls)
- **Native `mitmproxy` dial / `upstream_cert` / DNS TOCTOU / H2 `:authority` switching:** Mitigated by `upstream_cert=false`, `connection_strategy=lazy`, ticket-gated `open_connection`, `flow.response` via `egress_guard`, per-stream H2 check, extended static import guard, and host firewall on `egress_net`.
- **Single-container RCE blast radius (D2 accepted risk):** Mitigated by zero `data_net`/DB access, RAM-only credential-gated CA keys (`ca.key_released` audited), `breachlab_proxy` read-only kill-switch Redis ACL, zero KEK/audit/session secrets, `cap_drop: [ALL]`, `read_only`, non-root.
- **Encoded traversal & chunked smuggling:** Normalized dual-check denying ambiguity, raw bytes sent only when unambiguous & allowed; strict bounded `h11` chunked streaming rejecting `CL+TE`/malformed chunks.
- **History secret leaks & capacity bypass:** Default-on redaction before `tsvector` indexing, audited single-item reveal (`no-store`, `60 s` re-mask), `100%` capacity blocks new in-scope traffic (`503 HISTORY_CAPACITY_FULL`).
- **Compromised proxy stealing inactive project CA keys:** Mitigated by requiring an active, unexpired, non-revoked proxy credential bound to that exact `project_id` and failing closed if `ca.key_released` audit write fails.
- **Operational risks:** `mitmproxy` internal API changes (pinned version + dial-block regression test); `google-re2` wheel build (Debian-slim base); Docker Desktop `overlayfs` latency vs `p95 ≤ 50 ms` / `500 ms` benchmarks (report real numbers).
