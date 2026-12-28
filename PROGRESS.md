# BreachLab Progress

## Phase 1 — Foundation, Access Control, Scope, Authorization & Audit

- [x] **Plan:** Saved approved Phase 1 plan with user modifications 1–5 to [PLAN.md](file:///home/mantra/Documents/BreachLab/PLAN.md).
- [x] **Task 1 — Repo skeleton, Docker Compose (internal-only `backend`), secrets bootstrap & fail-fast config**
  - **Built:**
    - [compose.yaml](file:///home/mantra/Documents/BreachLab/compose.yaml), [compose.lab.yaml](file:///home/mantra/Documents/BreachLab/compose.lab.yaml), [.env.example](file:///home/mantra/Documents/BreachLab/.env.example)
    - [scripts/bootstrap_secrets.sh](file:///home/mantra/Documents/BreachLab/scripts/bootstrap_secrets.sh) (`0700` dir, `0400` secrets & ECDSA P-256 dev TLS cert/key)
    - [docker/caddy/Dockerfile](file:///home/mantra/Documents/BreachLab/docker/caddy/Dockerfile) (strips `cap_net_bind_service` file capability so Caddy runs under `cap_drop: [ALL]` + `no-new-privileges: true`), [docker/caddy/Caddyfile](file:///home/mantra/Documents/BreachLab/docker/caddy/Caddyfile), [docker/caddy/Frontend.Caddyfile](file:///home/mantra/Documents/BreachLab/docker/caddy/Frontend.Caddyfile)
    - [docker/postgres/init-roles.sh](file:///home/mantra/Documents/BreachLab/docker/postgres/init-roles.sh) (`scram-sha-256`, `migrator`, `app_rw`, `audit_append`, `NOLOGIN BYPASSRLS` `audit_chain_owner`)
    - [docker/redis/entrypoint.sh](file:///home/mantra/Documents/BreachLab/docker/redis/entrypoint.sh) (mode-`0400` ACL file in `/tmp`, `default` disabled, dangerous commands denied, `maxmemory-policy noeviction`)
    - [backend/Dockerfile](file:///home/mantra/Documents/BreachLab/backend/Dockerfile), [backend/pyproject.toml](file:///home/mantra/Documents/BreachLab/backend/pyproject.toml), [backend/app/config.py](file:///home/mantra/Documents/BreachLab/backend/app/config.py), [backend/app/main.py](file:///home/mantra/Documents/BreachLab/backend/app/main.py) (`/api/v1/health` only), [backend/worker_main.py](file:///home/mantra/Documents/BreachLab/backend/worker_main.py)
    - [frontend/Dockerfile](file:///home/mantra/Documents/BreachLab/frontend/Dockerfile) & minimal static health page (`frontend/static/*`, no placeholder buttons)
    - [tests/infra/test_config_validator.py](file:///home/mantra/Documents/BreachLab/tests/infra/test_config_validator.py) & [tests/infra/test_task1.py](file:///home/mantra/Documents/BreachLab/tests/infra/test_task1.py)
  - **Key hardening verified:**
    - `backend`, `frontend`, `worker`, `postgres`, and `redis` sit exclusively on `internal: true` networks with zero published ports.
    - Only `reverse_proxy` attaches to `edge_net` and publishes `127.0.0.1:${EDGE_HTTPS_PORT:-443}:8443` (tested on `19443` because host ports `443`, `8443`, and `9443` were already bound on this machine).
    - All 6 services run non-root (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, with CPU/memory/PID limits and pinned upstream `@sha256:` image digests.
    - `backend` cannot reach `1.1.1.1:443`, `8.8.8.8:53`, or resolve `example.com`.
    - PostgreSQL uses `scram-sha-256` and rejects wrong auth; Redis rejects unauthenticated and wrong-password connections and returns `NOPERM` on `FLUSHALL`, `CONFIG GET *`, and `MODULE LIST`.
  - **Test result:** `Ran 19 tests in 1.852s — OK` (`10` config validator unit tests + `4` Compose static security tests + `5` live stack tests).
- [ ] **Task 2** — Database migrations (`0001`–`0008`), DB roles, `audit_chain_owner`, RLS & crypto module
- [ ] **Task 3** — Append-only hash-chained audit service & multi-project verifier
- [ ] **Task 4** — Error contract, CSRF, sessions & WebSocket hub (first-frame CSRF; query-string CSRF rejected)
- [ ] **Task 5** — Authentication, mandatory TOTP MFA, recovery codes & lockout
- [ ] **Task 6** — Admin user management, dual-control MFA reset & offline CLI (`--break-glass`)
- [ ] **Task 7** — Projects, memberships, RBAC matrix & legal hold
- [ ] **Task 8** — Proxy credentials & kill-switch hooks
- [ ] **Task 9** — `packages/egress_guard` + AST import guard + lab/userinfo/rebinding tests
- [ ] **Task 10** — Target scope, subset classifier, lab targets & pass-through CRUD
- [ ] **Task 11** — Authorization records & encrypted evidence storage
- [ ] **Task 12** — Frontend Phase 1 UI (all 11 screens)
- [ ] **Task 13** — Phase 1 verification pass & docs
