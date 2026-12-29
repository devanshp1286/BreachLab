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
