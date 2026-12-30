# Project Specification: BreachLab (Web-Based VAPT Platform)

> **Status:** Approved MVP specification. All MVP defaults in [Section 11](#11-default-values--approval-status) are approved; Phase 8 extension defaults remain provisional. Ready for Phase 1 implementation planning (no code yet).

## 1. Role & Product Scope

You are a senior full-stack and application security engineer. Build a production-quality, web-based vulnerability assessment and penetration testing (VAPT) platform with capabilities comparable to Burp Suite Professional.

- Use an original name (`BreachLab`), original UI, and original code. Do not copy PortSwigger assets, branding, or text.
- Enforce **fail-closed security**: when scope, authorization, kill-switch, DNS validation, budget, or audit-write checks fail or are unavailable, no outbound request or privileged mutation proceeds.

### Working Rules
- Before coding, write a plan and wait for approval.
- Build only the requested phase. No mock data or placeholder buttons.
- Write unit and integration tests (including negative security tests and static import-boundary checks for the shared scope module), run them, and show the results.
- Test security features only against local OWASP Juice Shop or DVWA containers on an isolated lab network.
- Update `README.md` and `PROGRESS.md` at the end of each phase.

---

## 2. Technology Stack & High-Level Architecture

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, Monaco editor
- **Backend API:** Python, FastAPI, SQLAlchemy, Alembic (no direct internet egress; delegates all outbound requests to the egress/proxy layer)
- **Proxy & Egress Engine:** `mitmproxy` as a separate isolated service sharing the single `egress_guard` Python package (no direct PostgreSQL access)
- **Data & Queues:** PostgreSQL (with Row-Level Security and append-only audit privileges), Redis (job queues, atomic rate/budget counters, kill-switch pub/sub), background workers
- **Live Updates:** Authenticated, project-scoped WebSocket channel
- **Reverse Proxy / TLS Edge:** TLS 1.2+ (prefer TLS 1.3) terminating HTTPS for UI/API and WebSockets
- **Deployment:** Docker Compose with segmented networks (see [Section 6.6](#66-container-networking--runtime-hardening))

---

## 3. Release Structure: MVP vs. Post-MVP Roadmap

### 3.1 MVP (Phases 1–3) — Required for v1.0
1. **Phase 1 — Foundation, Access Control, Scope & Governance:**
   - Mandatory MFA login (TOTP + single-use recovery codes), hardened sessions, RBAC roles
   - Isolated projects and per-project memberships
   - Target scope rules and versioned `scope_hash`
   - Authorization records (target, approver, evidence, start/expiry, auto-invalidation)
   - Single shared scope/egress enforcement module (redirects, WebSockets, DNS rebinding defense, blocked address ranges, admin-approved lab targets)
   - Append-only, hash-chained audit log
   - Authenticated WebSocket live-update channel
2. **Phase 2 — Scoped Proxy, History & Traffic Controls:**
   - Scoped HTTP/1.1, HTTP/2, HTTPS (MITM), and WebSocket proxy via isolated `mitmproxy` service (out-of-scope blocked by default; optional approved per-project pass-through list)
   - Per-project CA certificate generation, encrypted key storage, download, and rotation
   - Intercept, modify, forward, and drop (HTTP & WebSocket)
   - Match-and-replace rules (linear-time / timeout-guarded)
   - Searchable proxy history (HTTP & WebSocket) with default credential redaction
   - Request budgets, concurrency limits, and always-visible Stop-All kill switch (project + global)
3. **Phase 3 — Manual Testing Workbench:**
   - Repeater (HTTP/1.1, HTTP/2, and WebSocket manual replay via `egress_guard`)
   - Decoder (encode/decode/hash/decompress chains)
   - Comparer (line/word/byte diffs)
   - Inspector (structured breakdown synced with raw editor)
   - Organizer (immutable snapshots, triage workflow, tags, notes, filtered export)

### 3.2 Post-MVP Roadmap (Phases 4–8) — Out of Scope for MVP
All roadmap phases remain disabled and unbuilt until Phases 1–3 meet every acceptance criterion and are explicitly approved. Every future outbound engine MUST use the shared `egress_guard` module, authorization checks, budgets, concurrency limits, and Stop-All kill switch.

- **Phase 4 — Automated Request Engines & Entropy:**
  - Intruder (4 attack types: Sniper, Battering Ram, Pitchfork, Cluster Bomb; payload processing; grep-match/extract; per-target rate limits; circuit breaker auto-pause)
  - Sequencer (statistical randomness and entropy analysis of session/CSRF tokens)
- **Phase 5 — Discovery & Crawling:**
  - Site map (populated from scoped history and crawls)
  - Crawler with sandboxed headless JavaScript rendering (browser egress forced strictly through `egress_guard`)
  - Content discovery (wordlists with strict budgets and scope checks)
  - Recorded logins (encrypted credential vault references; zero plaintext logging)
- **Phase 6 — Scanning:**
  - Passive scanner (offline analysis of captured traffic)
  - Active scanner (OWASP Top 10 and OWASP API Security Top 10 checks; requires valid authorization)
  - Declarative, non-code custom check format (validated schema, no arbitrary execution)
  - Mandatory finding evidence (`request`, `response`, reproduction steps), verification status (`Confirmed` / `Needs manual verification`), vulnerable-app & safe-case benchmarks (Juice Shop, DVWA, WebGoat), and optional Nuclei / OWASP ZAP scan-engine integration (see [Section 9.2](#92-findings-validation-benchmarks--optional-scan-engines-phase-6-and-later))
- **Phase 7 — Advanced Testing:**
  - Out-of-band (OOB) interaction server (isolated domain/container, per-project correlation tokens, retention caps)
  - Session handling rules and macros (strictly scoped and credential-redacted)
  - CSRF PoC generator (non-destructive HTML export with warning banner)
  - DOM XSS testing (sandboxed browser context)
- **Phase 8 — Reporting, Extensions, REST API & AI:**
  - Reports (HTML and PDF exports; redacted by default; checksummed manifests)
  - **Extensions (sandboxed, signed, permission-limited — see [Section 9.1](#91-sandboxed-signed-permission-limited-extensions-phase-8))**
  - Public REST API (scoped, expiring API tokens, rate limits, audit logging)
  - AI request analysis (explicit opt-in per project, mandatory pre-egress credential redaction, zero automatic sending of traffic)
- **Operational Hardening Roadmap (Post-MVP):**
  - Advanced backups & disaster recovery: `15 min` RPO (WAL/incremental PITR), immutable/write-once backup storage (versioning/Object Lock), and automated quarterly restore drills in an isolated zero-egress environment.

---

## 4. Roles, Permissions & API Error Contract (MVP)

### 4.1 Roles
| Role | Scope | Summary |
| --- | --- | --- |
| `Admin` | Platform-wide | Manages users, roles, global budgets, lab target allowlists, MFA resets, backups, legal holds, Global Stop-All, global audit logs, and all projects. |
| `Project Owner` | Assigned project(s) | Manages project settings, members, scope, authorizations (subject to separation of duties), CA rotation, exports, project deletions, Project Stop-All/Resume, and project audit logs. |
| `Tester` | Assigned project(s) | Uses proxy, CA download, intercept, match-and-replace, history (with audited single-item reveal), Repeater, Decoder, Comparer, Inspector, Organizer, redacted exports, and Project Stop-All (cannot approve authorizations, lab targets, or resume Project Stop-All). |
| `Viewer` | Assigned project(s) | Read-only access to redacted history, Repeater snapshots, Organizer items, scope, and authorization status. Cannot proxy, send traffic, reveal secrets, export traffic bodies, or mutate state. |
| `Auditor` | Platform-wide (read-only) | Read-only access to append-only audit logs, integrity check results, authorization metadata, and audit-log exports. Zero access to captured traffic, CA keys, or sending requests. |

### 4.2 MVP Permission Matrix
| Action | Admin | Project Owner | Tester | Viewer | Auditor |
| --- | :---: | :---: | :---: | :---: | :---: |
| Manage users / roles / MFA reset | Yes (step-up; 2nd Admin for Admin reset; offline CLI if only 1 Admin, or ≥ 2 with audited `--break-glass`) | No | No | No | No |
| Manage Lab Target allowlist | Yes (step-up) | No | No | No | No |
| Create / archive / delete project | Yes (step-up for delete) | Archive/Delete own (step-up) | No | No | No |
| Manage project members | Yes | Own project | No | No | No |
| Edit target scope | Yes | Own project | No | No | No |
| Manage approved proxy pass-through list | Yes (step-up) | Own project (step-up) | No | No | No |
| Submit authorization record | Yes | Own project | Yes (submit only) | No | No |
| Approve / revoke authorization | Yes (distinct approver*) | Own project (distinct approver*) | No | No | No |
| Download project CA certificate (public cert only) | Yes | Own project | Own project | No | No |
| Rotate project CA | Yes (step-up) | Own project (step-up) | No | No | No |
| Proxy traffic / Intercept / Match-and-Replace | Yes | Own project | Own project | No | No |
| Send Repeater HTTP/WS requests | Yes | Own project | Own project | No | No |
| Use Decoder / Comparer / Inspector | Yes | Own project | Own project | Read-only | No |
| View redacted history & Organizer | Yes | Own project | Own project | Own project | No |
| Edit / tag / delete Organizer items | Yes | Own project | Own project | No | No |
| Reveal single redacted secret in UI (audited) | Yes | Own project | Own project | No | No |
| Export redacted traffic / Organizer | Yes | Own project | Own project | No | No |
| Export unredacted traffic (if project policy allows) | Yes (step-up + encrypted) | Own project (step-up + encrypted) | No | No | No |
| Trigger Project Stop-All | Yes | Own project | Own project | No | No |
| Resume Project Stop-All | Yes (step-up) | Own project (step-up) | No | No | No |
| Trigger / Resume Global Stop-All | Yes (instant stop / step-up resume) | No | No | No | No |
| View global audit log / verify chain / export audit | Yes | Own project only (view) | No | No | Yes |
| Place / lift legal hold | Yes (step-up) | No | No | No | No |

*\*Distinct approver rule: requester cannot approve their own authorization record when ≥ 2 eligible approvers exist (default: strictly enforced; single-admin dev mode requires explicit environment override).*

### 4.3 Standard Error Contract
Every error response (API JSON and structured proxy error payload) MUST use a consistent schema containing:
- `error_code` (stable uppercase/snake-case identifier, e.g., `SCOPE_VIOLATION`, `AUTHZ_EXPIRED`, `KILL_SWITCH_ACTIVE`)
- `message` (safe, actionable plain-language summary — **never** stack traces, internal IPs, DB errors, secrets, or DNS answers revealing internal topology)
- `request_id` (UUID correlating with server logs)
- `retryable` (boolean) and optional `retry_after_seconds` (for `429`/`503`)
- `details` (optional non-sensitive field-level validation list)

Standard HTTP status codes: `400` malformed request/URL, `401` unauthenticated/expired session, `403` permission/scope/authorization/blocked-address denial, `404` missing or cross-project resource (no enumeration), `409` state conflict/optimistic lock mismatch, `413` payload exceeds size limit, `422` validation failure (e.g., invalid CIDR/evidence/regex), `423` resource locked by legal hold, `429` budget/rate/concurrency limit exceeded, `500` unexpected internal error (generic message only), `502` upstream TLS/protocol failure, `503` kill-switch active or fail-closed dependency unavailable, `504` DNS or upstream timeout.

---

## 5. Mandatory Safety Rules: Authorization, Shared Scope Engine & Address Blocking

### 5.1 Authorization Records
Every project MUST have a **valid** Authorization Record before any outbound request is forwarded by the proxy, sent by Repeater, or issued by any future roadmap engine. *(Approved default: **yes**, proxy forwarding requires a valid Authorization Record; out-of-scope traffic is blocked unless on the approved per-project pass-through list in [Section 5.2](#52-single-shared-scope--egress-enforcement-module-egress_guard), which is neither stored nor testable.)*

**Required fields:**
| Field | Specification |
| --- | --- |
| `authorization_id` | Server-generated UUID (immutable). |
| `project_id` | Owning project UUID (immutable). |
| `target` | Canonicalized list of authorized hosts, domains, IPs/CIDRs, ports, and path prefixes (must be equal to or a subset of project scope; global `*` prohibited). |
| `target_scope_version` & `scope_hash` | Monotonic scope version number and SHA-256 digest of the canonicalized project scope + bound lab targets at submission/approval time. |
| `requester` | `user_id` and role of the submitter. |
| `approver` | `user_id`, email, and role of the approver (plus optional external authorizer name/org/reference for client-signed engagements). |
| `evidence` | At least 1 mandatory artifact (signed RoE/SOW/letter or ticket reference + file) with SHA-256 content hash, MIME verified by magic bytes (`application/pdf`, `image/png`, `image/jpeg`, `text/plain`), max `10 MB` per file / `5` files per record, encrypted at rest, immutable after submission. |
| `start_at` | Server-validated UTC timestamp (inclusive). |
| `expires_at` | Server-validated UTC timestamp (exclusive); `expires_at > start_at`; default max duration `90 days` (Admin configurable up to `365 days`). |
| `allowed_modes` | Explicit capability flags (MVP: `proxy`, `repeater_manual`; Roadmap: `intruder`, `crawler`, `active_scan`, `oob`). |
| `status` | `pending`, `active`, `rejected`, `expired`, `revoked`, `invalidated_scope_change`. |
| `revoked_at`, `revoked_by`, `revocation_reason` | Populated on manual revocation. |
| `invalidated_at`, `invalidation_reason`, `superseded_by_id` | Populated on automatic scope-change invalidation or replacement. |

**Validity & Automatic Invalidation Rules:**
1. **Dynamic check on every outbound request:** Evaluated against authoritative server UTC time (client clock never trusted): `status == active` AND `start_at <= now_utc < expires_at` AND `record.scope_hash == current_project.scope_hash` AND target/mode match.
2. **Expiry:** Becomes invalid immediately at `now_utc >= expires_at` with zero grace period. UI shows countdown warnings at `7 days` and `24 hours` before expiry.
3. **Revocation:** Immediate transition to `revoked` by `Project Owner` or `Admin`. Publishes Redis invalidation event, cancels all in-flight connections/tasks for that project within `≤ 5 s`, and writes an immutable audit event.
4. **Scope change (widening vs. tightening):** Every modification to project include/exclude rules, allowed ports/paths, or project lab target entries increments `target_scope_version`, recomputes `scope_hash`, and runs a deterministic subset classifier comparing the new effective target set against the authorized target set:
   - **Scope widening (or ambiguous change):** Any addition of an include rule, host, subdomain wildcard, port, broader path prefix, removal/weakening of an exclude rule, addition/widening of a lab target entry, or any change the classifier cannot prove is a strict subset (fail-closed) immediately transitions all active authorizations for that project to `invalidated_scope_change`, terminates all in-flight connections/tasks within `≤ 5 s`, writes an immutable audit event (`scope.widened` / `authz.invalidated_scope_change`), and requires a fresh authorization record approved against the new `scope_hash`.
   - **Scope tightening (strict subset):** Removing include rules/hosts/ports, adding exclude rules, narrowing a path prefix, or revoking/narrowing a lab target entry **keeps** active authorization record(s) `active`, updates the effective tightened scope reference while preserving the original approved baseline hash, writes an immutable audit event (`scope.tightened` with before/after diff and hashes), immediately blocks newly excluded targets (`403 SCOPE_VIOLATION`), and terminates any in-flight connections/WebSockets to newly excluded targets within `≤ 5 s`.
5. **Re-authorization & immutability:** Expired, revoked, or invalidated records cannot be reactivated; a new record must be submitted and approved. Old records and evidence remain immutable and retained per [Section 7.1](#71-retention-policies).
6. **Separation of duties:** Requester cannot self-approve when ≥ 2 eligible approvers exist (default: `require_distinct_approver = true`).

### 5.2 Single Shared Scope & Egress Enforcement Module (`egress_guard`)
ALL outbound network requests across BreachLab MUST pass through **one single shared enforcement module** (`egress_guard`), including:
- `mitmproxy` (HTTP/1.1, HTTP/2, HTTPS `CONNECT`, decrypted inner requests, WebSocket upgrades & outbound frames)
- Repeater (HTTP/1.1, HTTP/2, manual redirect hops, WebSocket upgrades & outbound frames)
- All future roadmap engines (Intruder, Crawler/headless browser proxy, Active Scanner, Session Macros, OOB verifier, sandboxed Extensions with `network:scoped_egress`, AI connectors)

**No other module** may invoke raw HTTP/TCP/UDP/WebSocket clients (`httpx`, `requests`, `aiohttp`, `websockets`, raw `socket`, `urllib`) for outbound target traffic. This invariant MUST be enforced by an automated CI/test static-analysis import guard. Upstream proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are ignored for target egress.

**Mandatory Validation Pipeline (fail-closed at every step):**
1. **Kill-switch check:** Verify neither Global nor Project Stop-All is active (unavailable state = stopped).
2. **Scheme & URL canonicalization:** Allow only `http`, `https`, `ws`, `wss`. Reject `file`, `ftp`, `gopher`, `dict`, `data`, `javascript`, `ldap`, `unix`, userinfo ambiguity (`user@host`), backslashes, control chars/CRLF, null bytes, non-canonical/double percent-encoding, and IPv6 zone IDs (`%eth0`). Normalize IDNA/punycode and trailing dots deterministically.
3. **Header / authority integrity:** Reject multiple or conflicting `Host` headers, HTTP/1.1 `Host` mismatch against URL host, HTTP/2 `:authority` mismatch against TLS SNI / `CONNECT` host (preventing domain fronting / request smuggling out of scope), and conflicting `Content-Length` / `Transfer-Encoding`.
4. **Authorization & mode check:** Confirm project has an `active`, time-valid, non-revoked, matching-`scope_hash` Authorization Record permitting the requested mode and target.
5. **Scope rule evaluation:** **Exclude/deny rules always take precedence over include/allow rules.** Match canonical scheme, exact hostname or explicitly anchored subdomain wildcard (`*.example.com` — never bare `*`, never suffix collisions like `allowed.com.evil.com`), explicit port allowlist, and RFC 3986 normalized path prefix (reject `/../` traversal escaping an allowed prefix).
6. **Literal IP normalization & DNS resolution (DNS rebinding defense):**
   - Reject obfuscated IP literals (decimal `2130706433`, octal `0177.0.0.1`, hex `0x7f000001`, shorthand `127.1`) before canonical parsing.
   - Resolve hostname via hardened configured resolver (`3 s` timeout, max `5` CNAME hops; `/etc/hosts` bypassed unless explicit lab mapping).
   - Unwrap embedded/transition IPv6 addresses (`::ffff:0:0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`) and evaluate inner IPv4 addresses.
   - Validate **every** returned IPv4 (`A`) and IPv6 (`AAAA`) address against blocked ranges ([Section 5.3](#53-blocked-address-ranges--admin-approved-lab-targets)) and scope IP/CIDR rules. **Never** fall back from a blocked/failed IP family to an unvalidated family.
   - **IP pinning (no TOCTOU):** Connect the outbound TCP/TLS socket directly to the **validated pinned IP**, preserving original hostname for TLS SNI, certificate verification, and `Host`/`:authority` header. Clients must never perform a second DNS lookup after validation.
   - **Re-validation & pool TTL:** Re-resolve and re-validate on every new connection, on Repeater `Send`, and after max `60 s` (or DNS TTL, whichever is shorter). If a hostname resolves to a newly blocked or out-of-scope IP, immediately drop pooled connections, fail closed (`EGRESS_DNS_REBIND_BLOCKED`), and emit a high-severity audit event.
7. **Budget & concurrency reservation:** Atomically reserve budget tokens and concurrency slots in Redis ([Section 8](#8-request-budgets-concurrency-limits--stop-all-button)).
8. **Redirects (hop-by-hop enforcement):** Disable automatic redirect following globally (`follow_redirects = false`). When redirect following is enabled (e.g., per-tab option in Repeater or future crawler), manually resolve `Location` and re-execute steps 1–7 for **every single hop**. Default max hops: `10` (hard ceiling `20`). Strip `Authorization`, `Cookie`, and `Proxy-Authorization` on cross-origin redirects by default. Block `https -> http` / `wss -> ws` downgrades unless explicitly opted in during manual Repeater replay.
9. **WebSockets (`ws` / `wss`):**
   - Run steps 1–8 on the initial HTTP `Upgrade` handshake (`3xx` redirect responses follow hop-by-hop rules).
   - Re-check kill-switch, authorization validity, `scope_hash`, and message/byte budgets on **every outbound WebSocket frame** (not only at handshake).
   - On expiry, revocation, scope change, or Stop-All, immediately transmit close frame and hard-terminate socket within `≤ 5 s`.
   - Cap frame size (`1 MB`). Strip `permessage-deflate` from WebSocket compression offers (no WS compression; reject if negotiated upstream anyway).
10. **Proxy out-of-scope behavior & approved pass-through list:**
    - **Blocked by default:** Out-of-scope `CONNECT` and HTTP/WS requests are blocked fail-closed (`403 Forbidden`, `SCOPE_VIOLATION`), and BreachLab generates a downloadable per-project **PAC (Proxy Auto-Config)** file so client browsers route non-target traffic directly.
    - **Approved per-project pass-through list (optional):** `Admin` or `Project Owner` (with MFA step-up, audited as `passthrough.updated`) may maintain an explicit per-project pass-through list (canonical exact hostnames or anchored subdomain wildcards plus explicit ports; bare `*` prohibited). Traffic matching the pass-through list:
      - Is **blindly relayed/tunneled only** (no TLS MITM decryption, no intercept, no match-and-replace).
      - Is **not stored** in proxy history, search index, Organizer, or payload logs.
      - Is **not testable** (cannot be sent to or replayed by Repeater or any future Intruder/Crawler/Scanner engine — those engines strictly require in-scope targets with a valid authorization).
      - **Still enforces `egress_guard` controls:** Stop-All kill switch, URL/scheme/host-header canonicalization, DNS resolution + IP pinning / DNS rebinding defense, and **all blocked address ranges** ([Section 5.3](#53-blocked-address-ranges--admin-approved-lab-targets)). Pass-through cannot bypass blocked addresses or reach internal/metadata/platform hosts.
      - Active pass-through tunnels terminate within `≤ 5 s` on Stop-All or removal from the list.
11. **Fail-closed dependencies:** Resolver errors, timeouts, internal exceptions, or inability to read current scope/authorization/kill-switch/budget state MUST block the request (`503` / `504`), never allow it.

### 5.3 Blocked Address Ranges & Admin-Approved Lab Targets
**Blocked by default for all projects (IPv4 & IPv6, including unwrapped embedded addresses):**
| Category | Blocked CIDRs / Hostnames | Overridable by Admin Lab Allowlist? |
| --- | --- | :---: |
| Loopback | `127.0.0.0/8`, `::1/128` | Only if explicitly approved (excluding BreachLab's own ports/services) |
| Unspecified / "This" | `0.0.0.0/8`, `::/128` | **Never** |
| Link-local | `169.254.0.0/16`, `fe80::/10` | **Never** |
| Private (RFC 1918 & ULA) | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | Yes (per-project lab entry, excluding platform subnets) |
| Carrier-Grade NAT (RFC 6598) | `100.64.0.0/10` | **Never** (contains cloud metadata space) |
| Special-use / Docs / Benchmarking | `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` | Yes (only explicit narrow lab CIDR/IP) |
| Multicast / Reserved / Broadcast | `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `ff00::/8` | **Never** |
| **Cloud & Orchestrator Metadata** | `169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.253/32`, `169.254.169.123/32`, `fd00:ec2::254/128`, `100.100.100.200/32`, `168.63.129.16/32`, `192.0.0.192/32`; hostnames `metadata.google.internal`, `metadata.goog`, `metadata`, `instance-data`, `metadata.azure.com`, `kubernetes.default`, `kubernetes.default.svc`, `kubernetes.default.svc.cluster.local`, `host.docker.internal`, `gateway.docker.internal` | **NEVER (hard-locked)** |
| **Platform Own Addresses & Services** | All BreachLab Docker Compose subnets (`edge_net`, `app_internal_net`, `data_net`), dynamically discovered host/container IPs, BreachLab API/UI public hostnames (`PLATFORM_SELF_HOSTS`), `PLATFORM_RESERVED_CIDRS`, and BreachLab DB/Redis/backend/proxy-control ports | **NEVER (hard-locked)** |

**Admin-Approved Lab Target Rules:**
- Only `Admin` with fresh MFA step-up (`≤ 10 min`) can create, modify, or revoke a Lab Target allowlist entry.
- Entries attempting to match any **NEVER** category (metadata, link-local, unspecified, CGNAT, multicast/reserved, or BreachLab internal services/hosts) are hard-rejected (`403`/`422`) and audited.
- Every entry is **per-project** (not global) and requires: exact IP (`/32` or `/128`) or narrow CIDR (max `/24` IPv4, `/112` IPv6), explicit port allowlist (`1–16` ports; wildcard all-ports forbidden), human label (e.g., `"Local OWASP Juice Shop"`), justification/ticket, and expiry date (default `30 days`, max `90 days`).
- A Lab Target entry alone never authorizes requests: the target must **also** match the project's Target Scope and a valid Authorization Record.
- Adding or widening a Lab Target (or any non-strict-subset change) invalidates bound authorizations (`invalidated_scope_change`). Revoking or strictly narrowing a Lab Target (e.g., removing a port or shrinking CIDR) is treated as **scope tightening**: active authorizations remain valid, the change is audited, and in-flight traffic to the removed IP/port is terminated within `≤ 5 s`.
- All UI views and audit events involving a lab override carry a visible `LAB_OVERRIDE` badge/flag.

---

## 6. Security Design

### 6.1 Project Isolation
- Every domain record (traffic history, WebSocket frames, CA certificate, scope rules, authorizations, evidence, match-and-replace rules, Repeater tabs, Organizer items, exports, Redis keys, WS rooms, budgets, Stop-All state) is strictly scoped to a single `project_id`.
- Enforce isolation at **multiple layers**:
  1. Application service layer checks caller authentication, active membership, and role on `project_id`.
  2. PostgreSQL foreign keys and Row-Level Security (RLS) policies enforce `project_id` boundaries as defense in depth.
  3. Cross-project resource lookups always return `404 Not Found` (preventing ID enumeration).
  4. Redis keys (`proj:{project_id}:...`) and WebSocket rooms (`project:{project_id}`) are strictly namespaced.
  5. Encrypted file/object storage uses random UUID keys partitioned by `project_id` (no user-supplied paths).
  6. Proxy isolation: every proxied client connection authenticates via a short-lived, revocable per-user/per-project proxy credential binding traffic unambiguously to `{project_id, user_id}`. Each project uses its own **per-project CA certificate** (default) so trust roots and captures never overlap across projects.

### 6.2 Key and Secret Management
- **Envelope encryption:** All sensitive stored data (captured request/response bodies & headers, WebSocket payloads, CA private keys, TOTP seeds, evidence files, encrypted exports, backups) is encrypted using AES-256-GCM with per-project/scoped Data Encryption Keys (DEKs), wrapped by a Key Encryption Key (KEK).
- **KMS abstraction:** Production integrates with cloud KMS / HSM / HashiCorp Vault; local Docker Compose default loads the KEK from a mounted `0400` Docker Secret file (never committed to git, baked into images, passed via public env inspection, or exposed to the frontend).
- **Secret separation:** Distinct keys/credentials for (1) KEK, (2) audit-log HMAC signing, (3) session token hashing salt (if keyed), (4) PostgreSQL roles, (5) Redis ACL credentials, (6) `mitmproxy` ↔ internal control-plane auth token/mTLS certs, and (7) backup encryption key (stored separately from the primary host/DB).
- **Rotation:** Every ciphertext stores `key_id`/version. Default rotation schedule: KEK `365 days` (re-wrap DEKs without downtime), project DEKs `90 days` (or immediately on suspected compromise), internal service tokens `90 days`.
- **Fail-fast startup:** Services refuse to start if required secrets are missing, default/placeholder values, `< 256 bits` entropy, or overly permissive file modes.
- **Zero secret logging:** Structured log scrubber strips passwords, cookies, bearer/API tokens, TOTP seeds, recovery codes, private keys, and raw sensitive bodies from logs, error responses, traces, and crash dumps.
- **Password hashing:** Argon2id (`m = 64 MiB`, `t = 3`, `p = 1`) with unique per-user random salt.
- **CA private key handling:** Encrypted with DEK at rest; held in memory only inside the isolated `mitmproxy` service for active projects; never downloadable via UI/API.

### 6.3 Sessions & Authentication Hardening
- **Opaque server-side sessions:** Cryptographically random `≥ 256-bit` tokens; only SHA-256 token hashes are stored server-side (PostgreSQL + Redis). No long-lived stateless JWTs.
- **Cookie security:** `HttpOnly`, `Secure` (HTTPS enforced; localhost HTTP dev gated behind explicit dev-only flag), `SameSite=Lax` (`Strict` on sensitive endpoints where compatible), `__Host-` cookie prefix over HTTPS.
- **CSRF protection:** Synchronizer token header (`X-CSRF-Token`) + strict `Origin`/`Referer` verification on all state-changing API calls and WebSocket upgrades.
- **Rotation & fixation defense:** Session ID rotates on login, MFA verification, password change, and MFA step-up.
- **Timeouts:** Idle timeout `30 min`; absolute lifetime `12 h`; MFA step-up freshness `10 min` (required for lab target changes, authorization approval/revocation, CA rotation, unredacted export, bulk/project deletion, Resume Stop-All, user/role/MFA resets, legal holds, and audit exports).
- **Concurrent sessions:** Default max `5` active sessions per user (oldest evicted with audit log entry and notice).
- **Immediate revocation:** Logout, password change, role downgrade, account disable, MFA reset, and "Sign out all sessions" invalidate server-side sessions, proxy credentials, and active WebSocket connections within `≤ 5 s`.
- **Brute-force protection:** Per-IP and per-account rate limits; `5` consecutive failed password or MFA attempts trigger a `15 min` lockout (doubling progressively up to `24 h`; Admin unlock audited). Generic error messages prevent account enumeration.
- **Password policy:** Min `12` chars, max `128` chars (no arbitrary complexity trivia; check common/breached list if available offline).
- **Proxy credentials:** Generated per `{user_id, project_id}` session (never the user's login password), stored hashed, rotatable, capped in lifetime (default `12 h` matching session), and revoked immediately on session/user/membership revocation.

### 6.4 MFA & MFA Recovery
- **Mandatory MFA:** Required for **every** user account. First-time login without MFA issues a restricted enrollment-only session unable to access any project or platform endpoint until enrollment succeeds.
- **Supported factor (MVP):** TOTP (RFC 6238, 6-digit, `30 s` step, `±1` step clock skew, server-side replay protection blocking reuse of any code in the same time window). *(WebAuthn/FIDO2 passkeys recommended as optional enhancement or Phase 4 follow-up.)*
- **Secret protection:** TOTP seed encrypted with DEK at rest, shown once at enrollment, never returned again by any API.
- **Recovery codes:** Generate `10` single-use codes (`≥ 80 bits` entropy each), displayed once at enrollment, stored only as Argon2id or salted SHA-256 hashes. Regenerating codes requires MFA step-up and immediately invalidates all prior codes (audited). Using a code invalidates it immediately, sends user alert, writes high-severity audit event, and prompts re-enrollment when `≤ 2` remain.
- **Lost device / no recovery codes (no self-service email bypass):**
  1. Non-Admin user: `Admin` initiates MFA reset after MFA step-up and recording an out-of-band verification note/ticket ID.
  2. `Admin` account: Requires **dual-control approval by a second `Admin`** (self-reset blocked).
  3. **Offline CLI break-glass reset:** Performed via an **audited offline CLI** requiring direct host/container console access (never exposed via HTTP API, UI, Redis, or any network socket):
     - **Precondition:** Normally verifies that exactly one active `Admin` account exists; fails closed and refuses to run if `≥ 2` active `Admin` accounts exist (directing operators to the dual-control flow above) **unless** the explicit `--break-glass` flag is supplied (e.g., when multiple Admins are simultaneously locked out).
     - **Inputs & confirmation:** Requires explicit target admin identifier (`--user-id` / `--email`), mandatory `--reason` / ticket reference, and interactive typed confirmation of the account identifier. When `--break-glass` is used with `≥ 2` active `Admin` accounts, requires an additional explicit break-glass acknowledgment and records `break_glass: true` (plus active Admin count) in the audit event.
     - **Fail-closed audit logging:** Writes a non-suppressible append-only audit event (`auth.offline_mfa_reset`) via the `audit_append` DB role recording OS operator user, hostname, UTC timestamp, target admin ID, `break_glass` flag (`true`/`false`), active Admin count, and reason; rolls back the reset if the audit write fails.
     - **Result:** Clears TOTP seed, invalidates recovery codes, revokes all sessions/WebSockets/proxy credentials, forces fresh MFA enrollment on next login, and displays an alert banner upon next sign-in (and alerts remaining active Admins when `break_glass: true`).
  4. **Reset side effects:** Immediately revokes all active sessions, WebSockets, proxy credentials, and remaining recovery codes; requires fresh MFA enrollment on next login; alerts user and Admins.

### 6.5 Append-Only Audit Log
- **Immutability:** Dedicated `audit_events` table accessed by runtime services using a least-privilege DB role with `INSERT` + `SELECT` only (no `UPDATE`, `DELETE`, `TRUNCATE`, or `ALTER`). PostgreSQL trigger blocks `UPDATE`/`DELETE` unconditionally as defense in depth.
- **Tamper evidence:** Monotonic `seq_no` + SHA-256 hash chain (`event_hash = SHA256(prev_hash || canonical_event_json)`), plus optional HMAC signing with a dedicated audit key and periodic checkpoint digest exported to external write-once/WORM storage in production. Daily automated integrity verification job + on-demand `Admin`/`Auditor` verify endpoint. Any mismatch/gap triggers an immediate critical alert.
- **Required fields:** `event_id` (UUID), `seq_no`, `occurred_at` (server UTC), `actor_user_id` / `service_id`, `actor_role`, `actor_ip`, `user_agent` (truncated `256` chars), `session_id_hash`, `project_id` (nullable for global events), `action` (dot-namespaced verb), `target_resource_type`, `target_resource_id`, `outcome` (`allowed`/`denied`/`success`/`failure`), `reason_code`, `metadata` (strictly redacted — never credentials, raw bodies, TOTP seeds, or keys), `prev_hash`, `event_hash`.
- **Mandatory audited events (non-exhaustive, never suppressed):** login/logout/lockout, MFA enroll/reset/offline CLI reset (`auth.offline_mfa_reset`, recording `break_glass` flag)/recovery-code use, session revocations, role/membership changes, project create/archive/delete, scope changes (`scope.widened`/`scope.tightened`), pass-through list changes (`passthrough.updated`), authorization submit/approve/reject/revoke/expire/scope-invalidate, lab target add/edit/revoke, CA download/rotate, match-and-replace rule edits, unredacted UI reveal, exports, deletion requests/completions, legal holds, budget/limit edits, history capacity stop (`history.capture_stopped_capacity`), Stop-All engage/resume, audit exports, and integrity check failures.
- **Anti-DoS aggregation:** Repeated identical high-volume `egress.blocked` or `budget.exceeded` events may be aggregated per `(project_id, target_host, reason_code)` within a `60 s` window while preserving exact `suppressed_count`. Security-critical mutations are **never** aggregated or dropped.
- **Fail-closed critical mutations:** If writing the audit record fails for any privileged or security-critical mutation, the entire DB transaction **rolls back** and the action fails (`503`).
- **Access & export:** `Admin` and `Auditor` view global audit logs; `Project Owner` views own project's audit events only. Exported audit bundles include SHA-256 manifest; the export itself is audited.

### 6.6 Container Networking & Runtime Hardening
Segmented Docker Compose networks (least privilege):
| Network | Internal Only? | Attached Services | Purpose |
| --- | :---: | --- | --- |
| `edge_net` | No (host ingress only) | `reverse_proxy`, `frontend`, `backend` | TLS-terminated UI/API & WS ingress (`443`; bound to `127.0.0.1` by default in dev). Optional authenticated proxy listener port (also `127.0.0.1` by default in dev). |
| `app_internal_net` | **Yes** (`internal: true`) | `backend`, `redis`, `worker`, `mitmproxy` (control plane only) | Authenticated internal RPC/policy snapshots, Redis queues/budgets/pub-sub. **No internet egress.** |
| `data_net` | **Yes** (`internal: true`) | `postgres`, `backend`, `worker` | Database access isolated from `frontend` and `mitmproxy`. Compromise of proxy cannot directly touch DB or audit logs. |
| `egress_net` | No (egress only, firewalled) | `mitmproxy` / dedicated egress executor (and future scan workers) | Only container path allowed to reach approved external targets. Firewall rules block RFC 1918, link-local, metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), `app_internal_net`, and `data_net` subnets at L3/L4 behind `egress_guard`. |
| `lab_targets_net` | **Yes** (`internal: true`) | `mitmproxy` / egress executor + local OWASP Juice Shop / DVWA containers (dev/test only; Phase 6+ adds local WebGoat) | Isolated test lab network; unreachable from `postgres`, `redis`, `backend`, or `frontend`, and **blocked by default** in `egress_guard` unless Admin adds a per-project Lab Target entry. |

**Runtime Hardening:**
- All containers run as **non-root UID/GID**, `read_only: true` root filesystem (size-capped `tmpfs` for `/tmp`), `cap_drop: [ALL]`, `no-new-privileges: true`, and explicit CPU/memory/PID limits.
- Never publish `postgres` (`5432`), `redis` (`6379`), backend internal API, or worker control ports to host interfaces.
- Never mount `/var/run/docker.sock` into any application container.
- PostgreSQL uses `SCRAM-SHA-256` and least-privilege roles (`app_rw`, `audit_append`, `migrator`). Redis enforces ACL + password/TLS.
- Pin container images by version/digest; generate SBOM and scan images in CI.

---

## 7. Data Rules

### 7.1 Retention Policies
Automated daily purge worker enforces per-class retention (Admin may adjust within platform bounds). Projects placed on `legal_hold` pause all retention purges and deletions until released (step-up + audited).

| Data Class | Approved Default Retention | Min / Max Bounds | Notes |
| --- | --- | --- | --- |
| Proxy HTTP & WebSocket history | `90 days` | `7–365 days` | Also capped at `10 GB` encrypted / `500,000` items per project. Warn at `80%`; FIFO auto-delete of oldest **unpinned, non-Organizer** items at `95%`; never auto-deletes pinned or Organizer items; at `100%`, if nothing can be deleted, **block new in-scope traffic (`503 HISTORY_CAPACITY_FULL`)** with a clear persistent warning and audit event (pass-through traffic is not stored). |
| Repeater tab request/response history | `90 days` | `7–365 days` | Tracks project traffic retention. |
| Organizer saved items & snapshots | `180 days` | `30–730 days` | Independent of raw history purge; retained `30 days` past project archive. |
| Dropped / expired intercept queue metadata | `7 days` | `1–30 days` | Unsaved dropped bodies purged after `24 h`. |
| Authorization records & evidence files | `365 days` post-expiry | `365 days – 7 years` | Immutable; longer than traffic for accountability. |
| Append-only audit logs | `365 days` hot | `90 days – 7 years` (cold archive option) | Cannot be purged by project deletion. |
| Expired / revoked sessions | `30 days` | `7–90 days` | Active sessions cleared immediately on revocation. |
| Generated export artifacts | `7 days` TTL | `1–30 days` | Signed download link expires in `15 min`. |
| Soft-deleted project recovery window | `30 days` | `0–90 days` | Immediately inaccessible in UI/API; expedited purge requires step-up + dual control. |
| Encrypted backups | Daily `30 d`, Weekly `12 w`, Monthly `12 m` | See [Section 7.5](#75-backups--recovery) | MVP: encrypted daily backup (`24 h` RPO). Immutable storage, `15 min` RPO, and quarterly drills are Post-MVP roadmap. |

### 7.2 Credential Redaction
- **Default-on automatic redaction** applies to UI display, full-text search indexes, application logs, audit logs, error responses, exports, and future Phase 8 AI payloads.
- **Redacted targets:**
  - Headers (case-insensitive): `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `X-Access-Token`, `Private-Token`, plus custom project-defined sensitive headers.
  - Query/body keys (nested JSON, form-urlencoded, multipart, XML): `password`, `passwd`, `pass`, `secret`, `token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `client_secret`, `session`, `sessionid`, `sid`, `jwt`, `bearer`, `otp`, `totp`, `code`, `recovery_code`, `credit_card`, `card_number`, `cvv`, `ssn`, `private_key`.
  - Pattern detectors: JWT strings (`eyJ...`), cloud access keys (`AKIA...`/`ASIA...`), common provider PAT prefixes, PEM private key blocks, `Basic`/`Bearer` schemes.
- **Deterministic masked placeholder:** `[REDACTED:<type>:<hmac8>]` (project-salted HMAC-SHA256 8-hex fingerprint) so analysts and Comparer can tell whether two values matched or changed without exposing the secret.
- **Storage & indexing:** Raw captured traffic is stored **encrypted at rest** (for replay accuracy). Full-text search indexes store **redacted text only**.
- **Privileged single-item reveal:** `Tester`, `Project Owner`, and `Admin` may click "Reveal" on a single item in UI (never `Viewer` or `Auditor`). Response sets `Cache-Control: no-store`, logs an audited `history.unredacted_viewed` event, and auto-re-masks after `60 s`.

### 7.3 Export Rules
- **MVP formats:** JSON (BreachLab schema), HAR 1.2, CSV (metadata indexes only), single-item raw HTTP `.txt`.
- **Redacted by default.** Unredacted exports are **disabled by default per project**; if explicitly enabled by `Admin`, require: `Project Owner` or `Admin` role, MFA step-up, typed acknowledgment + reason, mandatory encrypted archive (passphrase `≥ 16` chars or PGP/age recipient key — no plaintext unredacted download), watermarked manifest (exporter, UTC time, project, redaction status, SHA-256), and high-severity audit event.
- **Hard-blocked from export (never exportable):** CA private keys, KEK/DEKs, user password hashes, TOTP seeds, recovery codes, internal service tokens.
- **Safety & limits:** Max `250 MB` uncompressed / `50,000` records per export job; async worker job cancellable by Stop-All; max `2` concurrent exports per user; `Content-Disposition: attachment`; `X-Content-Type-Options: nosniff`; CSV formula-injection neutralization (prefix leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`).

### 7.4 Deletion Rules
- **Supported scopes:** Single history item, filtered bulk history, Organizer item, full project deletion, and user deactivation/PII pseudonymization (audit log entries retain opaque `actor_user_id` pseudonym).
- **Guards:** Blocked with `423 Locked` if under `legal_hold`. Bulk/project deletion requires `Project Owner` or `Admin`, MFA step-up, and typed confirmation (exact project slug or item count).
- **Execution pipeline:**
  1. Immediately halt project outbound traffic/tasks/proxy credentials (via Stop-All mechanism).
  2. Soft-delete tombstone (immediately hidden in UI/API; caches and download links invalidated) with `30-day` recovery window for full project deletion (expedited immediate purge available to `Admin` with step-up + dual control for data spillage).
  3. Hard purge: **crypto-shred** project DEK(s), delete DB rows, wipe encrypted object-storage blobs, purge search index entries, and write immutable `deletion.completed` audit event (counts + reason, zero deleted payload content).
- Audit logs and authorization records are **excluded** from traffic/project deletion and retained per [Section 7.1](#71-retention-policies).

### 7.5 Backups & Recovery
- **MVP scope:** Automated **daily encrypted full backups** (`24 h` RPO, `4 h` RTO) of PostgreSQL + encrypted evidence/object store + key-wrap manifest.
- **Encryption & key separation:** Encrypted with a **dedicated backup key** stored separately from the primary DB/KEK host (preventing single-compromise decryption). No plaintext traffic, CA private keys, or live session cookies.
- **Retention & verification:** Daily `30 days`, Weekly `12 weeks`, Monthly `12 months`. SHA-256 checksum verified on every backup run.
- **Safe restore default:** Restored environments boot with **Global Stop-All engaged**, all proxy credentials and sessions invalidated, and all authorization records re-evaluated against current UTC time before any traffic can resume.
- **Post-MVP Roadmap:** `15 min` RPO (continuous WAL/incremental PITR), immutable/write-once backup storage (versioning/Object Lock), and automated **quarterly** restore drills into an isolated zero-egress environment validating decryption, DB consistency, and audit log hash-chain integrity.

---

## 8. Request Budgets, Concurrency Limits & Stop-All Button

### 8.1 Request Budgets (Atomic Redis Enforcement, Fail-Closed)
Every outbound HTTP request, **every redirect hop**, WebSocket upgrade, and outbound WebSocket frame counts toward hierarchical budgets. If Redis is unavailable, requests fail closed (`503`).

| Level | RPS | Req / Min | Req / Day | Bytes / Day |
| --- | :---: | :---: | :---: | :---: |
| Global platform | `200` | `6,000` | `500,000` | `50 GB` |
| Per-project | `50` | `1,500` | `100,000` | `10 GB` |
| Per-user | `20` | `600` | — | — |
| Per-target `(host, port)` | `10` | `600` | — | — |
| Outbound WS frames | `30 / conn`, `100 / project` | — | — | Shares byte budget |

- Exceeding any budget blocks the request before dialing (`429 Too Many Requests` + `Retry-After` + `budget_scope`), emits an aggregated audit event (`60 s` window), and updates UI budget meters in real time over WebSocket.
- `Admin` may raise limits up to configured hard ceilings (MFA step-up + audited).
- Future automated tasks (Phase 4–6) additionally enforce per-task total request cap, max duration, and error circuit breaker (auto-pause after `50` consecutive target errors or `> 50%` `5xx`/timeout rate over 20 requests).

### 8.2 Concurrency Limits
| Dimension | Approved Default |
| --- | :---: |
| Global outbound HTTP / WS connections | `200` HTTP / `50` WS |
| Per-project outbound HTTP / WS connections | `50` HTTP / `20` WS |
| Per-target `(host, port)` outbound HTTP / WS | `10` HTTP / `5` WS |
| Per-user in-flight Repeater requests | `5` |
| Per-user concurrent export jobs | `2` |
| Global background worker jobs | `10` |
| Per-user concurrent UI WebSocket sessions | `10` |

Excess requests fail fast (`429` or `503`) rather than queuing unboundedly in memory.

### 8.3 Stop-All Button (Emergency Kill Switch)
- **Placement & UX:** Fixed, always-visible high-contrast button in the global top bar on every authenticated view, plus keyboard shortcut (`Ctrl+Shift+Esc` / `Cmd+Shift+Esc`).
  - **Project Stop-All** (`Tester`, `Project Owner`, `Admin`): halts the active project.
  - **Global Stop-All** (`Admin` only): halts all projects and workers platform-wide.
- **Instant engage, gated resume:** **Zero confirmation modal** when engaging Stop-All (single click). Disengaging/resuming requires `Project Owner` (project) or `Admin` (project/global), **MFA step-up**, reason text, and re-check of valid authorizations.
- **Persistence & fail-closed:** State persisted in both **PostgreSQL** and **Redis** (survives restarts/crashes). Unreadable kill-switch state is treated as `stopped = true`.
- **Measurable SLA:**
  - `0` new outbound requests initiated `≤ 1 s` after server receives Stop-All.
  - `100%` of in-flight HTTP requests, redirect chains, active WebSocket connections (client + upstream), pending intercept forwards, and cancellable background jobs terminated within `≤ 5 s` (hard socket abort at `5 s`).
  - Rejected requests return `503 Service Unavailable` (`KILL_SWITCH_ACTIVE`); WebSockets close with `1001`.
  - Writes non-suppressible append-only audit events (`stop_all.engaged`, `stop_all.resumed`) including aborted counts.
  - Persistent banner displayed across all views until resumed.

---

## 9. Post-MVP Roadmap Requirements

### 9.1 Sandboxed, Signed, Permission-Limited Extensions (Phase 8)

Applies to **Phase 8 (Post-MVP Roadmap)**. Extensions are strictly prohibited from running untrusted in-process Python or JavaScript inside `backend`, `mitmproxy`, or `worker`.

1. **Mandatory Cryptographic Signing:**
   - Extensions must ship as immutable versioned bundles with manifest, SBOM, and detached signature (Ed25519 / Sigstore cosign).
   - Verified against an `Admin`-managed trusted-publisher keyring on install, update, **and** every load/startup. Unsigned, tampered, expired, or revoked bundles are hard-rejected and audited.
2. **Sandboxed Execution:**
   - Run inside a **WASM/WASI runtime** (preferred) or isolated unprivileged micro-container (gVisor/strict seccomp, `read_only` FS, `cap_drop: [ALL]`, no host/DB/Redis/secrets access).
   - Hard per-invocation quotas (provisional defaults: `128 MB` RAM, `5 s` wall-clock timeout, `1 MB` I/O payload, `5` concurrent invocations) + circuit breaker auto-disabling extensions on repeated crashes/timeouts.
3. **Explicit Least-Privilege Permissions (Admin MFA step-up approval per project/global):**
   - Grantable: `history:read_redacted` (default), `history:read_unredacted` (disabled by default; high-risk), `repeater:transform` (pure transform, zero network), `findings:write` (Organizer/notes), `ui:panel` (sandboxed iframe with strict CSP and no access to parent cookies/tokens), `network:scoped_egress` (disabled by default; **must** route exclusively through `egress_guard`, inheriting scope, authorization, blocked IPs, budgets, and Stop-All).
   - **Never grantable (hard-denied):** direct DB/Redis access, KEK/DEKs, CA private keys, session tokens, audit-log mutation, scope/authorization/lab-target edits, Stop-All bypass, or raw sockets.
4. **Revocation & Kill Switch:** Global/Project Stop-All terminates running extensions within `≤ 5 s`. Admin publisher/version revocation unloads all instances immediately. All install, permission, revocation, and failure events are audit-logged.

### 9.2 Findings, Validation Benchmarks & Optional Scan Engines (Phase 6 and Later)

Applies to **Phase 6 and all later phases** (passive scanner, active scanner, custom checks, OOB/DOM XSS tests, and any optional external scan engine).

1. **Mandatory Finding Evidence:**
   - Every finding MUST include:
     - The exact triggering **request** (HTTP request or WebSocket frame sequence).
     - The corresponding **response** (HTTP response, WebSocket response, or correlated OOB interaction evidence).
     - Clear, deterministic **reproduction steps** (ordered steps and/or sanitized replay/Repeater reference allowing independent verification).
   - Finding requests and responses follow [Section 6.2](#62-key-and-secret-management) (encrypted at rest) and [Section 7.2](#72-credential-redaction) (redacted by default in UI, search, logs, and exports, with audited reveal).
2. **Mandatory Verification Status:**
   - Every finding MUST be explicitly marked as either:
     - **`Confirmed`** — backed by deterministic, reproducible proof plus complete request, response, and reproduction steps.
     - **`Needs manual verification`** — passive/heuristic/low-confidence signals or findings not yet deterministically proven.
   - Findings missing request, response, or reproduction steps MUST NOT be marked `Confirmed`.
3. **Vulnerable-Application Benchmark Suite:**
   - Automated scan-engine tests MUST run against local, isolated **OWASP Juice Shop**, **DVWA**, and **OWASP WebGoat** containers on `lab_targets_net` (each configured with an Admin-approved per-project Lab Target entry and valid Authorization Record).
   - Maintain a versioned **list (ground-truth manifest) of known vulnerabilities** per target app and image version (mapping vulnerability class, endpoint/parameter, and expected severity).
   - Every benchmark run MUST produce a structured report listing:
     - **Detected** (true positives matching known vulnerabilities)
     - **Missed** (known vulnerabilities not detected / false negatives)
     - **False positives** (reported findings not in the known-vulnerability list or failing reproduction)
4. **Patched & Safe-Case Regression Tests:**
   - Maintain a test suite of **patched or safe/hardened cases** (e.g., parameterized queries, output-encoded responses, valid CSRF defenses, hardened authz/headers/CORS, and non-vulnerable control routes).
   - **Pass requirement:** Tests against patched or safe cases MUST report **nothing** (`0` findings / `0` false positives).
5. **Optional Extra Scan Engines (Nuclei / OWASP ZAP):**
   - Provide an optional, **disabled-by-default** integration allowing **Nuclei** and/or **OWASP ZAP** to run as extra scan engines alongside BreachLab's built-in scanner.
   - **Mandatory licence check:** Before bundling, enabling, or shipping either engine, complete and record a licence check covering the engine binary, templates/add-ons/rulesets, redistribution, and commercial-use terms, with explicit `Admin` sign-off.
   - **Enforced scope, rate limits & isolation:** External engine containers MUST have **no direct internet or internal-network egress**; 100% of their outbound traffic MUST be forced through BreachLab's shared `egress_guard` boundary and held to the exact same controls: valid Authorization Record, target scope, blocked IP/metadata/platform ranges, DNS rebinding protection, request budgets and rate limits (including the `10 RPS` default per-target cap), concurrency caps, circuit breaker, Stop-All kill switch (`≤ 1 s` block new / `≤ 5 s` terminate), and audit logging.
   - **Evidence & verification parity:** Imported findings retain engine source metadata, MUST meet the request/response/reproduction-steps requirement above, and default to `Needs manual verification` unless independently reproduced as `Confirmed`. Engine versions and templates/add-ons are pinned and integrity-verified; unapproved remote auto-updates are disabled.

---

## 10. Measurable MVP Acceptance Criteria (Phases 1–3)

Every criterion below MUST pass via automated unit, integration, and security tests (against local OWASP Juice Shop / DVWA containers only) before the corresponding phase is accepted.

### Phase 1 — Foundation, Access Control, Scope, Authorization & Audit

#### 10.1 Authentication, MFA & MFA Recovery
- **Functional:** Users cannot access any API or UI route without completing password + TOTP MFA. First login forces MFA enrollment in a restricted enrollment-only session. `10` single-use recovery codes are generated at enrollment, hashed at rest, displayed once, and each works exactly once.
- **Permissions:** Only `Admin` (MFA step-up) resets another user's MFA; resetting an `Admin` requires a 2nd `Admin`; self-reset is blocked. When **only one active `Admin` exists** (or when `≥ 2` active `Admin` accounts exist and the explicit audited `--break-glass` flag is passed), reset uses the audited offline CLI (never exposed over HTTP/UI).
- **Limits:** Password `12–128` chars (Argon2id `m=64 MiB, t=3, p=1`); TOTP `±1` step skew with replay blocked; `5` consecutive failures → `15 min` lockout (doubling up to `24 h`).
- **Errors & Security Tests:** Invalid password, unknown user, and wrong TOTP return identical generic `401` messages (`≤ 100 ms` timing-difference mitigation target). Replaying a used TOTP code or recovery code returns `401` and writes an audit event. Unauthenticated/un-enrolled access returns `401`/`403` on 100% of protected routes. Resetting MFA revokes 100% of sessions/proxy creds within `≤ 5 s`. Offline CLI tests verify: succeeds when 1 active `Admin` exists (without `--break-glass`), refuses when `≥ 2` active `Admin` accounts exist without `--break-glass`, succeeds when `≥ 2` active `Admin` accounts exist **only** with `--break-glass` (recording `break_glass: true` and active Admin count), logs `auth.offline_mfa_reset` to hash-chained audit log, revokes sessions/creds/recovery codes, forces MFA re-enrollment, and rolls back if the audit write fails.

#### 10.2 Session Management
- **Functional:** Opaque `≥ 256-bit` tokens stored SHA-256 hashed; cookies carry `HttpOnly`, `Secure`, `SameSite=Lax` (and `__Host-` on HTTPS); CSRF header + `Origin` enforced on 100% of state-changing requests and WS upgrades. Session ID rotates on login, MFA, password change, and step-up.
- **Permissions:** Users view/revoke only their own sessions; `Admin` can revoke any user's sessions (audited).
- **Limits:** Idle `30 min`, absolute `12 h`, MFA step-up `10 min`, max `5` concurrent sessions per user (6th evicts oldest).
- **Errors:** Missing/invalid CSRF returns `403 CSRF_INVALID`; stale step-up returns `403 STEP_UP_REQUIRED`; expired/revoked session returns `401` and closes active WS within `≤ 5 s`.

#### 10.3 Roles, Projects & Isolation
- **Functional:** Every route in [Section 4.2](#42-mvp-permission-matrix) enforces exact role & membership checks; RLS policies enabled on all project-owned tables; Redis keys and WS rooms partitioned by `project_id`.
- **Permissions:** Matrix-tested exhaustively across all 5 roles (`Admin`, `Project Owner`, `Tester`, `Viewer`, `Auditor`) for both allow and deny cases.
- **Limits:** Max `200` projects platform-wide (configurable); max `50` members per project; project slug `3–63` lowercase alphanumeric/hyphen chars.
- **Errors:** Cross-project IDs return `404` (never `403` revealing existence); unauthorized same-project action returns `403`; invalid/duplicate slug returns `409`/`422`.

#### 10.4 Target Scope & Authorization Records
- **Functional:** Canonical include/exclude rules produce deterministic `target_scope_version` and SHA-256 `scope_hash`. Authorization records store all required fields ([Section 5.1](#51-authorization-records)) including magic-byte-verified encrypted evidence files.
- **Permissions:** Only `Admin`/`Project Owner` edit scope; only `Admin`/`Project Owner` (`!= requester`) approve/revoke authorizations; `Tester` may submit; `Viewer` reads status only.
- **Limits:** Max `200` scope rules/project; evidence max `10 MB`/file and `5` files/record; default max validity `90 days` (Admin ceiling `365 days`).
- **Errors & Auto-Invalidation Tests:** Approving without evidence, with invalid MIME/oversized file, with `expires_at <= start_at`, or self-approving (when `≥ 2` approvers exist) returns `422`/`403`. **Scope widening or ambiguous diff** (adding include/host/port/lab target, removing exclude, broadening path/wildcard) immediately transitions active authorizations to `invalidated_scope_change` and stops active traffic within `≤ 5 s`. **Strict scope tightening** (adding exclude, removing include/port/lab target, narrowing path) keeps active authorizations `active`, logs `scope.tightened` with diff, immediately blocks newly excluded targets (`403 SCOPE_VIOLATION`), and terminates in-flight connections to them within `≤ 5 s`. Expiring clock or clicking revoke immediately blocks outbound requests (`403 AUTHZ_EXPIRED` / `AUTHZ_REVOKED`) with zero grace period.

#### 10.5 Shared Scope/Egress Enforcement (`egress_guard`) & Address Blocking
- **Functional:** One shared module used by proxy, Repeater, and future workers; CI static-analysis test fails if raw HTTP/WS client libraries are imported for outbound egress outside `egress_guard`.
- **Negative Security Tests (100% pass required):**
  - Out-of-scope host, excluded subpath, `/../` traversal, `allowed.com.evil.com`, `allowed.com@evil.com`, backslash URL, CRLF, dual `Host`, HTTP/2 `:authority` mismatch, non-HTTP/WS schemes (`file://`, `gopher://`, `ftp://`) → all blocked (`403`).
  - Redirect chains: in-scope `302` → out-of-scope host, `302` → `169.254.169.254`, `302` loop > `10` hops → blocked before dialing bad hop; cross-origin redirect strips `Authorization`/`Cookie`.
  - DNS rebinding test (controlled test DNS changing TTL/answer from allowed lab IP to `127.0.0.1` / `169.254.169.254` / out-of-scope IP between resolve and dial, and on pool expiry) → IP pinning prevents TOCTOU on first connection and drops/blocks on re-resolution (`EGRESS_DNS_REBIND_BLOCKED`).
  - All blocked IP formats: `127.0.0.1`, `127.1`, `2130706433`, `0177.0.0.1`, `0x7f000001`, `::1`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `64:ff9b::169.254.169.254`, `10.x`, `172.16.x`, `192.168.x`, `100.100.100.200`, `fc00::1`, `fe80::1%eth0`, `fd00:ec2::254`, metadata hostnames, and BreachLab DB/Redis/backend subnets → 100% blocked.
  - Admin lab target tests: attempting to allowlist `169.254.169.254`, `100.100.100.200`, `fe80::/10`, `10.0.0.0/8`, or BreachLab subnet fails with `403`/`422`; approving exact Juice Shop container IP:port on `lab_targets_net` works only inside that project with valid scope + authorization and emits `LAB_OVERRIDE` badge/audit.
  - Approved pass-through list tests: unlisted out-of-scope host returns `403 SCOPE_VIOLATION`; approved pass-through host is tunneled without TLS MITM, writes **zero** entries to history/search/Organizer, is rejected by Repeater (`403 SCOPE_VIOLATION`), is blocked if it resolves or rebinds to any blocked address (`127.0.0.1`, `169.254.169.254`, RFC 1918, platform subnet), and terminates within `≤ 5 s` on Stop-All.
  - WebSocket test: outbound frame after revocation/expiry/scope-change/Stop-All is blocked and socket closes `≤ 5 s`.
- **Limits:** DNS timeout `3 s`, CNAME depth `5`, pin/re-validate window `60 s`, connect timeout `10 s`, read timeout `30 s` (Repeater max `120 s`), lab CIDR max `/24` IPv4 / `/112` IPv6, max `16` ports/entry, lab expiry default `30 d` (max `90 d`).
- **Errors:** Resolver/DB/Redis failure returns `503`/`504` fail-closed (never allows traffic).

#### 10.6 Append-Only Audit Log & Live Update WebSocket
- **Functional:** Runtime DB role fails if attempting `UPDATE`/`DELETE`/`TRUNCATE` on `audit_events` (verified by integration test). Hash-chain integrity verifier passes on normal sequence and detects a simulated tampered/deleted row in test DB. Simulated audit-write failure rolls back privileged mutation transaction.
- **Permissions:** Global read/verify/export = `Admin` & `Auditor`; own project read = `Project Owner`; `Tester`/`Viewer` = `403`.
- **Limits:** Aggregation window `60 s` for repeated `egress.blocked`/`budget.exceeded`; max `10` UI WS connections/user; WS ping `30 s`, max frame `256 KB`.
- **Errors:** Tamper detection returns `integrity_status: FAILED` with offending `seq_no` and logs alert; unauthorized WS room subscription closes with policy code (`4403`).

---

### Phase 2 — Scoped Proxy, History, Budgets & Kill Switch

#### 10.7 Scoped Proxy Service (`mitmproxy`) & CA Certificate Management
- **Functional:** Successfully proxies HTTP/1.1, HTTP/2, HTTPS (TLS MITM with project CA leaf certs), and WebSocket traffic to an approved local OWASP Juice Shop / DVWA target. Per-project CA root (`RSA 3072`, `365 d`) + leaf (`ECDSA P-256`, `90 d`) generated with private key encrypted at rest via DEK. Downloadable public cert (`.pem`/`.crt`/`.der`) + per-project PAC file accurately excludes non-scoped hosts.
- **Performance:** Added proxy latency `p95 ≤ 50 ms` (non-intercepted, excluding target & initial DNS lookup) at `50 RPS` local benchmark.
- **Permissions:** `Admin`, `Project Owner`, `Tester` proxy & download public CA; `Project Owner`/`Admin` (step-up) rotate CA and manage pass-through list; `Viewer`/`Auditor` = `403`; CA private key never downloadable by any role.
- **Limits:** Request outbound cap `10 MB` (max `25 MB`), captured response body stored up to `10 MB` (larger truncated with `truncated: true` marker; streamed hard cap `20 MB`), WS frame `1 MB` (no compression; `permessage-deflate` offer stripped and rejected if negotiated), WS idle timeout `15 min`, CA expiry warning at `30 days`.
- **Errors:** Missing/invalid proxy credentials return `407 Proxy Authentication Required`; unlisted out-of-scope returns `403 SCOPE_VIOLATION` (zero upstream dial); approved pass-through hosts tunnel blindly without storage or testing while still enforcing `egress_guard` address blocks; upstream TLS errors return `502` (cert verification failure reported explicitly unless Admin/Project Owner enables explicit "Allow invalid upstream TLS for target" lab flag, never silently disabled); oversized request returns `413`.

#### 10.8 Intercept, Forward & Drop
- **Functional:** Toggleable HTTP request, HTTP response, and WebSocket message intercept; live queue updates over WS; user can edit headers/body/frame and forward (re-validated by `egress_guard` if modified!) or drop. Disabling intercept drains/forwards remaining items only if they pass scope/auth/kill-switch checks.
- **Permissions:** `Admin`, `Project Owner`, `Tester` only; `Viewer`/`Auditor` = `403`.
- **Limits:** Max `100` queued intercepted items/project (hard cap `500`); per-item hold timeout `120 s` (**on timeout: DROP fail-closed**, never auto-forward!).
- **Errors:** Editing an intercepted request to an out-of-scope host blocks forwarding (`403 SCOPE_VIOLATION`); overflow beyond queue cap drops new intercepted item with `503` + UI notification; Stop-All drops/cancels all held forwards within `≤ 5 s`.

#### 10.9 Match-and-Replace Rules
- **Functional:** Project-scoped rules apply in deterministic priority order to HTTP request/response headers, URL/query, body, and WebSocket text frames (before/after intercept as configured). Supports literal and safe regex modes.
- **Permissions:** `Admin`, `Project Owner`, `Tester` create/edit/toggle; `Viewer` read-only; all rule edits audited.
- **Limits:** Max `50` rules/project; pattern max `512` chars; replacement max `4,096` chars; linear-time regex engine (RE2) or `50 ms` hard timeout per evaluation; max body rewritten `2 MB`.
- **Errors:** Invalid or unsafe regex returns `422 INVALID_REGEX` (ReDoS test patterns rejected/bounded without CPU spike); rule rewriting target host/URL to out-of-scope is blocked by post-rule `egress_guard` check (`403`).

#### 10.10 Searchable Proxy History (HTTP & WebSocket)
- **Functional:** Captures all in-scope HTTP and WS exchanges (timestamp, method, URL, status, duration, sizes, MIME, TLS, `project_id`, `user_id`, redacted preview, binary indicator, `scope_rule_id`, `LAB_OVERRIDE` flag). Supports structured filters (method, host, status range, MIME, time range, has-WS, notes/tags) and full-text search over **redacted** content only.
- **Performance:** `p95 ≤ 500 ms` search & filter latency across `100,000` history records per project (default page `50`, max `200`).
- **Permissions:** `Admin`, `Project Owner`, `Tester` view redacted + audited single-item reveal (auto-re-mask `60 s`); `Viewer` redacted only (no reveal/export); `Auditor` = `403`.
- **Limits:** Default retention `90 days`, cap `500,000` records / `10 GB` encrypted per project. Warn at `80%` (UI banner + WS alert `history.capacity_warning`). At `95%`, FIFO auto-delete oldest **unpinned and non-Organizer-linked** records only. Auto-delete **never** removes pinned or Organizer items. At `100%`, if no eligible records remain to delete, **block new in-scope traffic (`503 HISTORY_CAPACITY_FULL`)** with a clear persistent warning banner and audit event (`history.capture_stopped_capacity`). Pass-through traffic is not stored and continues under pass-through rules.
- **Errors:** Invalid search syntax returns `400`; searching for a redacted secret returns zero matches (verified by security test); missing/cross-project ID returns `404`. Capacity test verifies pinned and Organizer items survive `95%`/`100%` pressure and new in-scope traffic is blocked (`503 HISTORY_CAPACITY_FULL`) with warning and audit event when all stored items are protected.

#### 10.11 Request Budgets, Concurrency Limits & Stop-All Button
- **Functional:** Budgets and concurrency limits in [Section 8](#8-request-budgets-concurrency-limits--stop-all-button) enforced atomically under parallel load test (no race-condition overshoot beyond `±0` on counter-checked sends). Always-visible Stop-All button present on every authenticated page and shortcut-accessible.
- **Permissions:** `Tester`/`Project Owner`/`Admin` engage Project Stop-All; `Project Owner`/`Admin` (step-up) resume Project Stop-All; `Admin` only engages/resumes (step-up) Global Stop-All.
- **Limits:** Per table in [Section 8.1–8.2](#81-request-budgets-atomic-redis-enforcement-fail-closed).
- **Errors & SLA Tests:** Load test firing bursts above budget yields exact `429` with `Retry-After` and zero excess upstream hits. Simulated Redis outage blocks outbound requests (`503`). Clicking Stop-All during active proxy + Repeater + WS traffic results in `0` new outbound requests after `≤ 1 s` and `100%` termination within `≤ 5 s`, persists across container restart, logs `stop_all.engaged`, and blocks resume without MFA step-up.

---

### Phase 3 — Manual Testing Workbench

#### 10.12 Repeater (HTTP/1.1, HTTP/2 & WebSocket)
- **Functional:** Send-from-History and new tab creation; Monaco raw request editor with syntax highlighting, request line/header/body auto-`Content-Length` option, HTTP/1.1 & HTTP/2 selector, manual `Follow redirects` toggle (default OFF; hop-by-hop `egress_guard`), cancel in-flight button, per-tab send history with back/forward, response raw/pretty/render-disabled preview (no active HTML/JS execution in BreachLab origin — sandboxed preview if ever added, plain text default), timing breakdown (DNS/connect/TLS/TTFB/total), byte counts, and WebSocket connect/send/history panel.
- **Permissions:** `Admin`, `Project Owner`, `Tester` send & edit; `Viewer` read-only saved snapshots; `Auditor` = `403`.
- **Limits:** Max `50` open tabs/user/project, `100` history items/tab, request body `10 MB`, rendered editor size `2 MB` (larger offered as safe download), timeout default `30 s` (max `120 s`), max `5` concurrent in-flight requests/user, max `10` redirect hops.
- **Errors:** Out-of-scope/authz/budget/kill-switch errors display structured banner inline without losing editor buffer; malformed raw HTTP returns `400` with line indicator; cancel aborts upstream socket within `≤ 2 s`; upstream timeout returns `504`.

#### 10.13 Decoder
- **Functional:** Deterministic client-side (zero outbound network) encode/decode/hash/format pipeline supporting URL, HTML entities, Base64, Base64URL, Hex, ASCII hex, Octal, Binary, Unicode escape, Gzip/Deflate, JWT **decode-only** (explicitly displays `"Signature NOT verified"` warning), and hashes (MD5, SHA-1, SHA-256, SHA-512). Supports chained transforms (up to `10` steps) and smart-decode suggestion without mutating input silently.
- **Permissions:** `Admin`, `Project Owner`, `Tester` full use; `Viewer` read-only use; `Auditor` = `403`.
- **Limits:** Input max `1 MB`; decompressed output hard cap `5 MB` (zip/gzip-bomb safe); max `10` chain steps; execution timeout `2 s`.
- **Errors:** Invalid input for selected codec shows exact byte/char offset error without clearing input; gzip bomb / size overflow returns `413` / inline safe error without tab freeze.

#### 10.14 Comparer
- **Functional:** Compare any two items sent from History, Repeater, WebSocket, or pasted text. Supports side-by-side and unified diff at byte, word, and line granularity; toggle to ignore volatile headers (`Date`, `X-Request-Id`, `Set-Cookie`, `ETag`, etc.); synchronized scrolling; difference navigation count. Zero outbound network.
- **Permissions:** `Admin`, `Project Owner`, `Tester`, `Viewer` (redacted items stay redacted unless privileged reveal); `Auditor` = `403`.
- **Limits:** Max `1 MB` per side (hard cap `2 MB`); diff compute timeout `2 s` (runs in Web Worker to prevent UI freeze).
- **Errors:** Oversized input shows explicit truncation/size error; timeout degrades gracefully with plain message and keeps UI responsive.

#### 10.15 Inspector
- **Functional:** Structured breakdown panel synced bi-directionally with Repeater's raw editor (and read-only on History/Organizer): request line, path segments, query parameters, headers, cookies, body (`form-urlencoded`, JSON, XML, multipart), auto-decoded selection preview (URL/Base64/JWT decode-only), and TLS summary (version, cipher, cert subject/SAN/expiry).
- **Permissions:** Matches parent view (`Repeater`/`History`/`Organizer`).
- **Limits:** Max parsed payload `2 MB`; JSON/XML nesting depth `32` (prevents parser DoS); max `500` headers/params inline before pagination.
- **Errors:** Malformed JSON/XML/multipart falls back cleanly to raw text notice without breaking editing or corrupting raw bytes (preserves exact bytes unless user edits a parsed field).

#### 10.16 Organizer
- **Functional:** Save immutable snapshots from Proxy History, Repeater, or WebSocket sessions (survives raw history retention purge). Triage statuses (`New`, `In-Progress`, `Confirmed`, `False-Positive`, `Resolved`, `Ignored`), optional severity (`Info`, `Low`, `Medium`, `High`, `Critical`), markdown-sanitized notes (zero script execution / strict XSS sanitization), custom tags, search/filter/sort, and selected-item export adhering to [Section 7.3](#73-export-rules).
- **Permissions:** `Admin`, `Project Owner`, `Tester` create/edit/tag/delete; `Viewer` read-only redacted; `Auditor` = `403`.
- **Limits:** Max `10,000` items/project; note max `16 KB`; max `10` tags/item (`32` chars each); snapshot body cap `10 MB` (same as History).
- **Errors:** XSS payloads inside notes or captured bodies render safely escaped (verified by security test); deleting linked raw history leaves Organizer snapshot intact; duplicate/invalid tag or exceeding cap returns `422`/`413`.

---

## 11. Default Values & Approval Status

All MVP defaults below (Tables A–E, excluding the provisional Phase 8 row) are **approved**. Phase 8 extension defaults remain **provisional** until Phase 8 planning.

### A. Authentication, Sessions & MFA
| Parameter | Default Value | Alternative / Notes | Status |
| --- | --- | --- | :---: |
| Password length / hash | `12–128` chars; Argon2id (`m=64 MiB, t=3, p=1`) | Higher memory if host RAM permits | Approved |
| MFA requirement | Mandatory TOTP for all users (`±1` step, replay blocked) | Add WebAuthn/FIDO2 in Phase 1 or Phase 4 | Approved |
| Recovery codes | `10` single-use (`≥ 80` bits), hashed, warn at `≤ 2` | `8–16` codes | Approved |
| Offline Admin MFA recovery | Audited offline CLI (1 active `Admin`, or `≥ 2` active `Admin`s only with `--break-glass`) | Dual-control UI reset when `≥ 2` Admins (preferred) | Approved |
| Idle / absolute session timeout | `30 min` idle / `12 h` absolute | `15–60 min` / `8–24 h` | Approved |
| MFA step-up freshness | `10 min` | `5–15 min` | Approved |
| Max concurrent sessions/user | `5` (oldest evicted) | `3–10` or reject new | Approved |
| Lockout threshold / duration | `5` failures → `15 min` (progressive to `24 h`) | `3–10` failures | Approved |
| Proxy credential lifetime | `12 h` (bound to session) | `1–24 h` | Approved |

### B. Authorization, Scope & Lab Targets
| Parameter | Default Value | Alternative / Notes | Status |
| --- | --- | --- | :---: |
| Authorization required for proxy forwarding | **Yes** (same as Repeater) | Out-of-scope uses pass-through rule below | Approved |
| Out-of-scope proxy traffic | **Block by default**; optional per-project approved pass-through list | Not stored, not testable, `egress_guard` address blocks apply | Approved |
| Scope-change invalidation mode | **Widening/ambiguous invalidates authz**; **strict tightening keeps authz** (audited) | Fail-closed if diff is not provably a subset | Approved |
| Distinct approver (separation of duties) | **Required** (`approver != requester` when `≥ 2` approvers) | Single-admin dev flag override | Approved |
| Authorization max validity | `90 days` (Admin ceiling `365 days`) | `30–365 days` | Approved |
| Authz expiry warnings | `7 days` and `24 hours` before expiry | Configurable | Approved |
| Evidence upload limit | `10 MB`/file, max `5` files (`PDF`, `PNG`, `JPEG`, `TXT`) | `5–25 MB` | Approved |
| DNS timeout / CNAME / pin window | `3 s` / `5` hops / `60 s` max re-validation | `1–5 s` / `30–120 s` | Approved |
| Redirect follow default / max hops | `false` / `10` max (hard cap `20`) | `5–20` hops | Approved |
| Connect / read timeout | `10 s` / `30 s` (Repeater max `120 s`) | Configurable | Approved |
| Lab target max CIDR / ports / expiry | `/24` IPv4, `/112` IPv6 / `16` ports / `30 d` (max `90 d`) | `/32`–`/128` strict single-host | Approved |

### C. Proxy, History & MVP Workbench Limits
| Parameter | Default Value | Alternative / Notes | Status |
| --- | --- | --- | :---: |
| CA certificate design | **Per-project** root `RSA 3072` (`365 d`), leaf `ECDSA P-256` (`90 d`), warn `30 d` | Single shared root CA | Approved |
| Outbound request / stored response cap | `10 MB` (max `25 MB`) / `10 MB` stored (`20 MB` streamed) | `5–50 MB` | Approved |
| WebSocket frame / compression / idle | `1 MB` / none (strip `permessage-deflate` offer) / `15 min` | Adjustable | Approved |
| Intercept queue / timeout behavior | `100` items (cap `500`) / `120 s` → **DROP (fail-closed)** | `60–300 s` | Approved |
| Match-and-replace limits | `50` rules, `512` char pattern, `4 KB` replace, `50 ms` timeout, `2 MB` body | Linear-time RE2 | Approved |
| History cap per project | `500,000` items / `10 GB` encrypted (warn `80%`, FIFO unpinned/non-Organizer at `95%`) | Never auto-deletes pinned or Organizer items; blocks new in-scope traffic (`503 HISTORY_CAPACITY_FULL`) with warning at `100%` | Approved |
| Proxy latency / search SLA | `p95 ≤ 50 ms` @ `50 RPS` / `p95 ≤ 500 ms` @ `100k` rows | Benchmark baseline | Approved |
| Repeater tabs / history / render cap | `50` tabs / `100` history / `2 MB` rendered | Adjustable | Approved |
| Decoder / Comparer / Inspector caps | `1 MB` (`5 MB` decomp, `10` steps) / `1 MB` (`2 s`) / `2 MB` (depth `32`, `500` items) | Adjustable | Approved |
| Organizer caps | `10,000` items/project, `16 KB` note, `10` tags | Adjustable | Approved |

### D. Budgets, Concurrency & Stop-All
| Parameter | Default Value | Alternative / Notes | Status |
| --- | --- | --- | :---: |
| Global budget (RPS / min / day / bytes) | `200` / `6,000` / `500,000` / `50 GB` | Tune per deployment | Approved |
| Project budget (RPS / min / day / bytes) | `50` / `1,500` / `100,000` / `10 GB` | Tune per engagement | Approved |
| User budget (RPS / min) | `20` / `600` | Adjustable | Approved |
| Target `(host, port)` budget (RPS / min) | `10` / `600` | Lower for fragile targets | Approved |
| WS outbound frame limit | `30 / conn`, `100 / project` | Adjustable | Approved |
| Concurrency (Global / Project / Target) | `200/50` / `50/20` / `10/5` (HTTP/WS) | Adjustable | Approved |
| Repeater / Export / Worker concurrency | `5` per user / `2` per user / `10` global | Adjustable | Approved |
| Project Stop-All roles | `Tester`, `Project Owner`, `Admin` engage; `Project Owner`/`Admin` resume (step-up) | Restrict engage to `Project Owner`/`Admin` | Approved |
| Stop-All SLA | `≤ 1 s` block new; `≤ 5 s` kill in-flight; **no confirm to stop** | Strict | Approved |
| Roadmap circuit breaker | `50` consecutive errors or `> 50%` `5xx`/timeout in 20 req | Adjustable per scan (Post-MVP) | Approved |

### E. Data Rules, Retention, Keys, Audit & Backups
| Parameter | Default Value | Alternative / Notes | Status |
| --- | --- | --- | :---: |
| Traffic & Repeater history retention | `90 days` | `7–365 days` | Approved |
| Organizer snapshot retention | `180 days` (archived `+30 d`) | `30–730 days` | Approved |
| Intercept dropped metadata / bodies | `7 days` / `24 h` | `1–30 days` | Approved |
| Authz records & evidence retention | `365 days` post-expiry | `7 years` for compliance | Approved |
| Audit log retention / aggregation | `365 days` hot (`90 d` min) / `60 s` window (noise only) | `7 years` cold WORM | Approved |
| Sessions / Export TTL / Link TTL | `30 d` / `7 d` / `15 min` | Adjustable | Approved |
| Unredacted export default | **Disabled** (if enabled: step-up + encrypted archive) | Remain permanently disabled | Approved |
| Unredacted UI single-item auto-mask | `60 s` | `15–120 s` | Approved |
| Export max size / rows | `250 MB` / `50,000` records | Adjustable | Approved |
| Soft-delete recovery window | `30 days` | `0–90 days` | Approved |
| Key rotation (KEK / DEK / svc tokens) | `365 d` / `90 d` / `90 d` | Shorter for high-security | Approved |
| MVP backups (retention / RPO / RTO) | `30 d` daily, `12 w` weekly, `12 m` monthly; encrypted daily; `24 h` RPO; `4 h` RTO | Post-MVP roadmap: `15 min` RPO (PITR), immutable storage, quarterly drills | Approved |
| Roadmap extension sandbox caps | `128 MB` RAM, `5 s` timeout, `1 MB` I/O, `5` concurrent | Revisit in Phase 8 | Provisional (Phase 8) |
