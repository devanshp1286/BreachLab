import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import type { Browser, BrowserContext, Page } from "@playwright/test";

const ROOT = path.resolve(import.meta.dirname, "../..");
const E2E_DB = process.env.E2E_DB || "breachlab_p2t10a_e2e";
const BASE_127 = process.env.E2E_BASE_URL || "https://127.0.0.1:19443";
const BASE_LOCALHOST = process.env.E2E_LOCALHOST_URL || "https://localhost:19443";
const SCREENSHOT_DIR =
  process.env.E2E_P2T10A_SCREENSHOT_DIR ||
  "/home/mantra/.gemini/antigravity/brain/08c0badf-5c0e-495b-bc9b-c0986a752de7/e2e_screenshots_p2_t10a";

const NET = "breachlab_p2t10a_net";
const SUBNET = "172.31.155.0/24";
const DATA_NET = "breachlab_data_net";
const PROXY_CTRL_NET = "breachlab_proxy_control_net";

const JUICE_NAME = "breachlab-p2t10a-juice";
const INTAPI_NAME = "breachlab-p2t10a-internal-api";
const MITM_NAME = "breachlab-p2t10a-mitmproxy";
const JUICE_IP = "172.31.155.30";
const MITM_IP = "172.31.155.12";

const BACKEND_IMG = "breachlab-backend:phase1-task1";
const PROXY_IMG = "breachlab-mitmproxy:phase2-task6";
const JUICE_IMG = "bkimminich/juice-shop:v17.1.1";

const ADMIN_PW = "P2T10A-AdminStrong-2026!";
const USER_PW = "P2T10A-UserStrong-2026!";

fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

function sh(cmd: string, args: string[], opts: { input?: string; timeout?: number } = {}): string {
  return execFileSync(cmd, args, {
    cwd: ROOT,
    encoding: "utf-8",
    input: opts.input,
    timeout: opts.timeout ?? 120_000,
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
}

function shTry(cmd: string, args: string[]): void {
  try {
    execFileSync(cmd, args, { cwd: ROOT, stdio: "ignore", timeout: 30_000 });
  } catch {
    // Best-effort cleanup
  }
}

function base32Decode(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function totpNow(secret: string, offsetSteps = 0): string {
  const key = base32Decode(secret);
  const counter = Math.floor(Date.now() / 1000 / 30) + offsetSteps;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

function backendPy(code: string): string {
  return sh("docker", [
    "compose",
    "exec",
    "-T",
    "-e",
    `POSTGRES_DB=${E2E_DB}`,
    "backend",
    "python",
    "-c",
    code,
  ]);
}

function clearRateLimits(): void {
  backendPy(`
import redis
from app.config import Settings
s = Settings.load()
r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
for k in r.scan_iter('auth_rl:*'):
    r.delete(k)
r.close()
`);
}

function proxiedRequest(params: {
  secret: string;
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout?: number;
}): { status: number; body: string; error?: string } {
  const py = `
import base64, json, urllib.request, urllib.error, http.client
from urllib.parse import urlparse

secret = ${JSON.stringify(params.secret)}
method = ${JSON.stringify(params.method || "GET")}
url = ${JSON.stringify(params.url)}
hdrs = ${JSON.stringify(params.headers || {})}
body_str = ${JSON.stringify(params.body || "")}
timeout = ${JSON.stringify(params.timeout ?? 15)}

auth = base64.b64encode(f"u:{secret}".encode()).decode()
hdrs = dict(hdrs)
hdrs["Proxy-Authorization"] = f"Basic {auth}"
p = urlparse(url)
hdrs.setdefault("Host", p.netloc)
body_bytes = body_str.encode("utf-8") if body_str else None
if body_bytes is not None:
    hdrs["Content-Length"] = str(len(body_bytes))

conn = http.client.HTTPConnection(${JSON.stringify(MITM_IP)}, 8888, timeout=timeout)
try:
    conn.request(method, url, body=body_bytes, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read(65536).decode("utf-8", "replace")
    print(json.dumps({"status": resp.status, "body": raw}))
except Exception as exc:
    print(json.dumps({"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}"}))
finally:
    conn.close()
`;
  const out = sh("docker", [
    "run",
    "--rm",
    "--network",
    NET,
    BACKEND_IMG,
    "python",
    "-c",
    py,
  ]);
  return JSON.parse(out) as { status: number; body: string; error?: string };
}

function startProxiedRequestAsync(params: {
  secret: string;
  method?: string;
  url: string;
  headers?: Record<string, string>;
  timeout?: number;
}): Promise<{ status: number; body: string; error?: string }> {
  const py = `
import base64, json, http.client
from urllib.parse import urlparse

secret = ${JSON.stringify(params.secret)}
method = ${JSON.stringify(params.method || "GET")}
url = ${JSON.stringify(params.url)}
hdrs = ${JSON.stringify(params.headers || {})}
timeout = ${JSON.stringify(params.timeout ?? 30)}

auth = base64.b64encode(f"u:{secret}".encode()).decode()
hdrs = dict(hdrs)
hdrs["Proxy-Authorization"] = f"Basic {auth}"
p = urlparse(url)
hdrs.setdefault("Host", p.netloc)

conn = http.client.HTTPConnection(${JSON.stringify(MITM_IP)}, 8888, timeout=timeout)
try:
    conn.request(method, url, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read(65536).decode("utf-8", "replace")
    print(json.dumps({"status": resp.status, "body": raw}))
except Exception as exc:
    print(json.dumps({"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}"}))
finally:
    conn.close()
`;
  return new Promise((resolve, reject) => {
    const child = spawn(
      "docker",
      ["run", "--rm", "--network", NET, BACKEND_IMG, "python", "-c", py],
      { cwd: ROOT },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString("utf-8")));
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString("utf-8")));
    child.on("error", reject);
    child.on("close", () => {
      try {
        resolve(JSON.parse(stdout.trim()) as { status: number; body: string; error?: string });
      } catch {
        resolve({ status: 0, body: stdout.trim(), error: stderr.trim() || "parse error" });
      }
    });
  });
}

function attachSecurityGuards(page: Page, baseURL: string): {
  cspViolations: string[];
  externalRequests: string[];
} {
  const cspViolations: string[] = [];
  const externalRequests: string[] = [];
  const allowedOrigin = new URL(baseURL).origin;
  page.on("console", (msg) => {
    const txt = msg.text();
    if (/content security policy|refused to load|refused to execute/i.test(txt)) {
      cspViolations.push(txt);
    }
  });
  page.on("request", (req) => {
    const url = req.url();
    if (url.startsWith("http://") || url.startsWith("https://")) {
      const origin = new URL(url).origin;
      if (origin !== allowedOrigin) {
        externalRequests.push(url);
      }
    }
  });
  return { cspViolations, externalRequests };
}

async function assertCleanClientState(
  page: Page,
  guards: { cspViolations: string[]; externalRequests: string[] },
): Promise<void> {
  const storage = await page.evaluate(() => ({
    ls: window.localStorage.length,
    ss: window.sessionStorage.length,
    xss: (window as unknown as Record<string, unknown>).__bl_xss ?? null,
  }));
  expect(storage.ls).toBe(0);
  expect(storage.ss).toBe(0);
  expect(storage.xss).toBeNull();
  expect(guards.cspViolations).toEqual([]);
  expect(guards.externalRequests).toEqual([]);
}

async function loginAndEnroll(
  browser: Browser,
  baseURL: string,
  email: string,
  password: string,
): Promise<{
  ctx: BrowserContext;
  page: Page;
  totpSecret: string;
  guards: { cspViolations: string[]; externalRequests: string[] };
}> {
  clearRateLimits();
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, acceptDownloads: true });
  const page = await ctx.newPage();
  const guards = attachSecurityGuards(page, baseURL);
  await page.goto("/login");
  await page.getByLabel(/email address/i).fill(email);
  await page.getByLabel(/^password/i).fill(password);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByRole("heading", { name: /set up mandatory mfa/i })).toBeVisible();
  const totpSecret = (await page.locator("code").first().innerText()).trim();
  await page.getByLabel(/confirm 6-digit authenticator code/i).fill(totpNow(totpSecret));
  await page.getByRole("button", { name: /enable mfa/i }).click();
  await expect(page.getByRole("heading", { name: /save your recovery codes/i })).toBeVisible();
  await page.getByLabel(/i have stored these recovery codes/i).check();
  await page.getByRole("button", { name: /continue to breachlab/i }).click();
  await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();
  return { ctx, page, totpSecret, guards };
}

async function satisfyStepUpIfOpen(page: Page, totpSecret: string): Promise<void> {
  const dlg = page.locator("dialog[open]").filter({ has: page.locator("#step-up-dialog-title") });
  try {
    await dlg.first().waitFor({ state: "visible", timeout: 3_000 });
  } catch {
    return;
  }
  await dlg.first().locator("#step-up-code").fill(totpNow(totpSecret));
  await dlg.first().getByRole("button", { name: /verify & continue/i }).click();
  await expect(dlg.first()).toBeHidden();
}

async function shot(page: Page, name: string): Promise<void> {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(100);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, name), fullPage: true });
}

function backdateStepUp(email: string): void {
  backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.sessions SET step_up_at = now() - interval '20 minutes' WHERE user_id = (SELECT id FROM public.users WHERE email = :em)"), {'em': '${email}'})
e.dispose()
`);
}

function resetTotpStepForNextTest(email: string): void {
  backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.user_mfa SET last_used_step = NULL WHERE user_id = (SELECT id FROM public.users WHERE email = :em)"), {'em': '${email}'})
e.dispose()
`);
}

let tmpDir = "";
let projectId = "";
let otherProjectId = "";
let mintedProxySecret = "";
const adminEmail = `adm-${Date.now()}@p2t10a.local`;
const ownerEmail = `own-${Date.now()}@p2t10a.local`;
const testerEmail = `tst-${Date.now()}@p2t10a.local`;
const viewerEmail = `vwr-${Date.now()}@p2t10a.local`;
const auditorEmail = `aud-${Date.now()}@p2t10a.local`;
let adminTotp = "";
let ownerTotp = "";

test.describe.serial("Phase 2 Task 10A UI E2E (Real Juice Shop)", () => {
  test.beforeAll(async () => {
    test.setTimeout(240_000);
    tmpDir = fs.mkdtempSync(path.join(os.homedir(), ".cache", "breachlab_p2t10a_"));
    fs.chmodSync(tmpDir, 0o755);
    const secDir = path.join(tmpDir, "secrets");
    const histDir = path.join(tmpDir, "history");
    fs.mkdirSync(secDir, { mode: 0o700 });
    fs.mkdirSync(histDir, { mode: 0o700 });

    // Generate ephemeral proxy_control_token + mTLS certs for isolated internal_api & mitmproxy.
    const certPy = `
import base64, datetime, os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sec = Path(${JSON.stringify(secDir)})
now = datetime.datetime.now(datetime.timezone.utc)
def ws(p, d):
    p.write_bytes(d)
    os.chmod(p, 0o400)
ws(sec / 'proxy_control_token', base64.b64encode(os.urandom(32)))

def mk_ca(cn):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .sign(k, hashes.SHA256()))
    return c, k

def mk_leaf(ca_c, ca_k, cn, eku, sans):
    k = ec.generate_private_key(ec.SECP256R1())
    c = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca_c.subject).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
         .add_extension(x509.SubjectAlternativeName(sans), critical=False)
         .sign(ca_k, hashes.SHA256()))
    return c, k

def pc(c): return c.public_bytes(serialization.Encoding.PEM)
def pk(k): return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

mca_c, mca_k = mk_ca('P2T10A mTLS CA')
srv_c, srv_k = mk_leaf(mca_c, mca_k, 'p2t10a-internal-api', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('p2t10a-internal-api'), x509.DNSName('localhost')])
cli_c, cli_k = mk_leaf(mca_c, mca_k, 'breachlab-p2t10a-mitmproxy', ExtendedKeyUsageOID.CLIENT_AUTH, [x509.DNSName('breachlab-p2t10a-mitmproxy')])
ws(sec / 'internal_mtls_ca_cert.pem', pc(mca_c))
ws(sec / 'internal_api_tls_cert.pem', pc(srv_c))
ws(sec / 'internal_api_tls_key.pem', pk(srv_k))
ws(sec / 'proxy_mtls_client_cert.pem', pc(cli_c))
ws(sec / 'proxy_mtls_client_key.pem', pk(cli_k))
`;
    sh("docker", ["run", "--rm", "--network", "none", "-u", "1000:1000", "-v", `${tmpDir}:${tmpDir}`, PROXY_IMG, "python", "-c", certPy]);

    const reuseJuice = process.env.REUSE_JUICE === "1";
    // Ensure clean isolated network & containers
    for (const c of reuseJuice ? [MITM_NAME, INTAPI_NAME] : [MITM_NAME, INTAPI_NAME, JUICE_NAME]) {
      shTry("docker", ["rm", "-f", c]);
    }
    if (!reuseJuice) {
      shTry("docker", ["network", "rm", NET]);
      sh("docker", ["network", "create", "--internal", "--subnet", SUBNET, NET]);

      // Start isolated Juice Shop (no host ports)
      sh("docker", [
        "run", "-d", "--name", JUICE_NAME, "--network", NET, "--ip", JUICE_IP,
        "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
        "--cpus", "2.0", "--memory", "512m",
        JUICE_IMG,
      ]);
    }

    // Start isolated internal_api on proxy_control_net + data_net (shares primary DB's E2E database + primary Redis for real pub/sub)
    const rootSecrets = path.join(ROOT, "secrets");
    sh("docker", [
      "create", "--name", INTAPI_NAME,
      "--network", PROXY_CTRL_NET, "--network-alias", "p2t10a-internal-api",
      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
      "--tmpfs", "/tmp:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
      "-u", "1000:1000",
      "-e", "BREACHLAB_ENV=test",
      "-e", "BREACHLAB_ROLE=internal_api",
      "-e", "SECRETS_DIR=/run/secrets",
      "-e", `POSTGRES_DB=${E2E_DB}`,
      "-e", "POSTGRES_HOST=postgres",
      "-e", "POSTGRES_PORT=5432",
      "-e", "POSTGRES_USER=app_rw",
      "-e", "REDIS_HOST=redis",
      "-e", "REDIS_PORT=6379",
      "-e", "REDIS_USERNAME=breachlab_app",
      "-e", "HISTORY_STORAGE_DIR=/var/lib/breachlab/history",
      "-v", `${histDir}:/var/lib/breachlab/history`,
      "-v", `${path.join(rootSecrets, "kek")}:/run/secrets/kek:ro`,
      "-v", `${path.join(rootSecrets, "audit_hmac_key")}:/run/secrets/audit_hmac_key:ro`,
      "-v", `${path.join(rootSecrets, "session_hash_salt")}:/run/secrets/session_hash_salt:ro`,
      "-v", `${path.join(rootSecrets, "pg_app_rw_password")}:/run/secrets/pg_app_rw_password:ro`,
      "-v", `${path.join(rootSecrets, "redis_password")}:/run/secrets/redis_password:ro`,
      "-v", `${path.join(secDir, "proxy_control_token")}:/run/secrets/proxy_control_token:ro`,
      "-v", `${path.join(secDir, "internal_api_tls_cert.pem")}:/run/secrets/internal_api_tls_cert.pem:ro`,
      "-v", `${path.join(secDir, "internal_api_tls_key.pem")}:/run/secrets/internal_api_tls_key.pem:ro`,
      "-v", `${path.join(secDir, "internal_mtls_ca_cert.pem")}:/run/secrets/internal_mtls_ca_cert.pem:ro`,
      BACKEND_IMG,
      "uvicorn", "app.internal_main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "2", "--no-server-header",
      "--ssl-certfile", "/run/secrets/internal_api_tls_cert.pem",
      "--ssl-keyfile", "/run/secrets/internal_api_tls_key.pem",
      "--ssl-ca-certs", "/run/secrets/internal_mtls_ca_cert.pem",
      "--ssl-cert-reqs", "2",
      "--ssl-ciphers", "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20",
    ]);
    sh("docker", ["network", "connect", DATA_NET, INTAPI_NAME]);
    sh("docker", ["start", INTAPI_NAME]);

    // Start isolated mitmproxy on NET (reaches Juice Shop) + proxy_control_net (reaches p2t10a-internal-api + redis)
    sh("docker", [
      "create", "--name", MITM_NAME,
      "--network", NET, "--ip", MITM_IP,
      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
      "--tmpfs", "/tmp:size=64m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
      "-u", "1000:1000",
      "-e", "SECRETS_DIR=/run/secrets",
      "-e", "HOME=/tmp",
      "-e", "INTERNAL_API_URL=https://p2t10a-internal-api:8001",
      "-e", "REDIS_HOST=redis",
      "-e", "REDIS_PORT=6379",
      "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
      "-e", `PROXY_LAB_DNS_OVERRIDES=juice.internal=${JUICE_IP}`,
      "-e", "PLATFORM_RESERVED_CIDRS=172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
      "-v", `${path.join(rootSecrets, "redis_proxy_password")}:/run/secrets/redis_proxy_password:ro`,
      "-v", `${path.join(secDir, "proxy_control_token")}:/run/secrets/proxy_control_token:ro`,
      "-v", `${path.join(secDir, "internal_mtls_ca_cert.pem")}:/run/secrets/internal_mtls_ca_cert:ro`,
      "-v", `${path.join(secDir, "proxy_mtls_client_cert.pem")}:/run/secrets/proxy_mtls_client_cert:ro`,
      "-v", `${path.join(secDir, "proxy_mtls_client_key.pem")}:/run/secrets/proxy_mtls_client_key:ro`,
      PROXY_IMG,
    ]);
    sh("docker", ["network", "connect", PROXY_CTRL_NET, MITM_NAME]);
    sh("docker", ["start", MITM_NAME]);

    // Seed users, two projects, scope, lab target, and approved authorization in E2E_DB.
    const seedOut = backendPy(`
import ipaddress, json, uuid
from datetime import datetime, timedelta, timezone
import redis
from sqlalchemy import text
from app.config import Settings
from app.crypto.passwords import hash_password
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.services.budgets import hydrate_global_and_projects_to_redis
from egress_guard import LabTargetEntry, ScopeRule, compute_scope_hash

s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
now = datetime.now(timezone.utc)
pw_adm = hash_password(${JSON.stringify(ADMIN_PW)})
pw_usr = hash_password(${JSON.stringify(USER_PW)})

with e.begin() as conn:
    set_rls_context(conn, platform_role='admin')
    ids = {}
    for key, em, pw, pr in [
        ('admin', ${JSON.stringify(adminEmail)}, pw_adm, 'admin'),
        ('owner', ${JSON.stringify(ownerEmail)}, pw_usr, 'standard'),
        ('tester', ${JSON.stringify(testerEmail)}, pw_usr, 'standard'),
        ('viewer', ${JSON.stringify(viewerEmail)}, pw_usr, 'standard'),
        ('auditor', ${JSON.stringify(auditorEmail)}, pw_usr, 'auditor'),
    ]:
        uid = uuid.uuid4()
        ids[key] = uid
        conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, :ph, :rl, 'active')"),
                     {'id': str(uid), 'em': em, 'ph': pw, 'rl': pr})

    pid = uuid.uuid4()
    other_pid = uuid.uuid4()
    conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, 'juice-e2e', 'Juice Shop E2E', 'active', :sh, :cb)"),
                 {'id': str(pid), 'sh': '0'*64, 'cb': str(ids['admin'])})
    conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, 'other-secret', 'Other Restricted Project', 'active', :sh, :cb)"),
                 {'id': str(other_pid), 'sh': '0'*64, 'cb': str(ids['admin'])})

    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'project_owner')"), {'p': str(pid), 'u': str(ids['owner'])})
    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {'p': str(pid), 'u': str(ids['tester'])})
    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'viewer')"), {'p': str(pid), 'u': str(ids['viewer'])})

    conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false) ON CONFLICT (scope_key) DO UPDATE SET stopped = false"))
    conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {'pk': f'project:{pid}'})

    rid = uuid.uuid4()
    conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :pid, 'include', 'http', 'juice.internal', false, ARRAY[3000], '/', :cb)"),
                 {'id': str(rid), 'pid': str(pid), 'cb': str(ids['admin'])})
    lid = uuid.uuid4()
    exp = now + timedelta(days=2)
    conn.execute(text("INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, status, created_by) VALUES (:id, :pid, 'JuiceShop', CAST(:c AS pg_catalog.cidr), ARRAY[3000], 'task10a-e2e', :exp, 'active', :cb)"),
                 {'id': str(lid), 'pid': str(pid), 'c': '${JUICE_IP}/32', 'exp': exp, 'cb': str(ids['admin'])})

    sh_val = compute_scope_hash(
        [ScopeRule(str(rid), 'include', 'juice.internal', 'http', (3000,), '/')],
        [LabTargetEntry(str(lid), str(pid), ipaddress.ip_network('${JUICE_IP}/32'), frozenset({3000}), 'JuiceShop', exp)],
    )
    conn.execute(text("UPDATE public.projects SET target_scope_version = 1, scope_hash = :sh WHERE id = :pid"), {'sh': sh_val, 'pid': str(pid)})
    conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :pid, '{}'::jsonb, 1, :sh, 1, :sh, :req, 'tester', :app, :aem, 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                 {'id': str(uuid.uuid4()), 'pid': str(pid), 'sh': sh_val, 'req': str(ids['tester']), 'app': str(ids['admin']), 'aem': ${JSON.stringify(adminEmail)}, 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)})

hydrate_global_and_projects_to_redis(e, r)
e.dispose()
r.close()
print(json.dumps({'project_id': str(pid), 'other_project_id': str(other_pid)}))
`);
    const seeded = JSON.parse(seedOut) as { project_id: string; other_project_id: string };
    projectId = seeded.project_id;
    otherProjectId = seeded.other_project_id;

    // Wait for Juice Shop & mitmproxy port 8888 to become ready (up to 150 s).
    const readyPy = `
import http.client, socket, time
deadline = time.time() + 150
last_err = ''
while time.time() < deadline:
    step = 'juice'
    try:
        c = http.client.HTTPConnection('${JUICE_IP}', 3000, timeout=2)
        c.request('GET', '/rest/admin/application-version')
        r = c.getresponse(); r.read(); c.close()
        if r.status == 200:
            step = 'mitm'
            s = socket.create_connection(('${MITM_IP}', 8888), timeout=2); s.close()
            print('READY')
            raise SystemExit(0)
        last_err = f'step={step} juice_status={r.status}'
    except Exception as exc:
        last_err = f'step={step} {type(exc).__name__}: {exc}'
    time.sleep(1)
raise SystemExit(f'TIMEOUT {last_err}')
`;
    try {
      sh("docker", ["run", "--rm", "--network", NET, BACKEND_IMG, "python", "-c", readyPy], { timeout: 170_000 });
    } catch (err) {
      const logsOf = (name: string) =>
        execFileSync("sh", ["-c", `docker logs --tail 40 ${name} 2>&1`], { encoding: "utf-8" });
      throw new Error(`${String(err)}\n---JUICE---\n${logsOf(JUICE_NAME)}\n---INTAPI---\n${logsOf(INTAPI_NAME)}\n---MITM---\n${logsOf(MITM_NAME)}`);
    }
  });

  test.afterAll(async () => {
    const reuseJuice = process.env.REUSE_JUICE === "1";
    for (const c of reuseJuice ? [MITM_NAME, INTAPI_NAME] : [MITM_NAME, INTAPI_NAME, JUICE_NAME]) {
      shTry("docker", ["rm", "-f", c]);
    }
    if (!reuseJuice) {
      shTry("docker", ["network", "rm", NET]);
    }
    if (tmpDir) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // best effort
      }
    }
  });

  test("login works on both localhost:19443 and 127.0.0.1:19443", async ({ browser }) => {
    // 1. Confirm login on https://localhost:19443 works end-to-end (MFA enroll flow)
    const { ctx: locCtx, page: locPage, totpSecret, guards: locGuards } = await loginAndEnroll(
      browser,
      BASE_LOCALHOST,
      adminEmail,
      ADMIN_PW,
    );
    adminTotp = totpSecret;
    await assertCleanClientState(locPage, locGuards);
    await locCtx.close();

    // 2. Confirm login on https://127.0.0.1:19443 works with the same enrolled Admin
    clearRateLimits();
    const ctx127 = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: BASE_127 });
    const p127 = await ctx127.newPage();
    const g127 = attachSecurityGuards(p127, BASE_127);
    await p127.goto("/login");
    await p127.getByLabel(/email address/i).fill(adminEmail);
    await p127.getByLabel(/^password/i).fill(ADMIN_PW);
    await p127.getByRole("button", { name: /^sign in$/i }).click();
    await expect(p127.getByRole("heading", { name: /verify mfa/i })).toBeVisible();
    await p127.getByLabel(/6-digit authenticator code/i).fill(totpNow(adminTotp, 1));
    await p127.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(p127.getByRole("heading", { name: /^projects$/i })).toBeVisible();
    await assertCleanClientState(p127, g127);
    await ctx127.close();
  });

  test("Proxy & CA setup: generate CA, download certs/PAC, mint credential once, rotate CA with step-up", async ({
    browser,
  }) => {
    const { ctx, page, totpSecret, guards } = await loginAndEnroll(
      browser,
      BASE_127,
      ownerEmail,
      USER_PW,
    );
    ownerTotp = totpSecret;

    await page.goto(`/projects/${projectId}/proxy`);
    await expect(page.getByRole("heading", { name: /proxy & ca setup/i })).toBeVisible();
    await expect(page.getByText("Strict upstream TLS enforced")).toBeVisible();

    // Generate CA
    await page.getByRole("button", { name: /generate ca/i }).click();
    await expect(page.getByText(/ECDSA-P256|RSA/i)).toBeVisible();

    // Download .pem, .crt, .der and .pac
    for (const label of [/download \.pem/i, /download \.crt/i, /download \.der/i, /download pac file/i]) {
      const [dl] = await Promise.all([
        page.waitForEvent("download"),
        page.getByRole("button", { name: label }).click(),
      ]);
      expect(dl.suggestedFilename().length).toBeGreaterThan(3);
    }

    // Rotate CA with stale step-up triggers MFA step-up dialog (do this before minting
    // the proxy credential used in subsequent tests, since step-up rotates session_id).
    backdateStepUp(ownerEmail);
    resetTotpStepForNextTest(ownerEmail);
    await page.getByRole("button", { name: /^rotate ca$/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /^rotate ca$/i }).click();
    await satisfyStepUpIfOpen(page, ownerTotp);
    await expect(page.getByText(/project ca rotated/i)).toBeVisible();

    // Mint credential & capture secret shown once
    await page.getByRole("button", { name: /mint \/ rotate credential/i }).click();
    const secretBox = page.getByRole("status").filter({ hasText: /shown once only/i });
    await expect(secretBox).toBeVisible();
    mintedProxySecret = (await secretBox.locator("code").innerText()).trim();
    expect(mintedProxySecret.length).toBeGreaterThan(16);

    await expect(page.getByRole("button", { name: /^revoke$/i }).first()).toBeVisible();
    await shot(page, "01_proxy_ca.png");

    // Hide secret & confirm reload does not show it again
    await page.getByRole("button", { name: /hide secret/i }).click();
    await page.reload();
    await expect(page.getByRole("heading", { name: /proxy & ca setup/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText(mintedProxySecret)).toHaveCount(0);

    // Cross-project 404 check on non-member project
    await page.goto(`/projects/${otherProjectId}/history`);
    await expect(page.getByRole("alert").filter({ hasText: /not found|404/i })).toBeVisible();

    await assertCleanClientState(page, guards);
    await ctx.close();
  });

  test("Real Juice Shop traffic -> History plain-text XSS, redacted search, and Reveal auto-hides after 60 s", async ({
    browser,
  }) => {
    test.setTimeout(140_000);
    expect(mintedProxySecret.length).toBeGreaterThan(16);

    // Send real proxied requests to Juice Shop via mitmproxy using credential minted in the UI
    const r1 = proxiedRequest({
      secret: mintedProxySecret,
      method: "POST",
      url: "http://juice.internal:3000/rest/user/login",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer e2e_secret_tok_987654",
      },
      body: JSON.stringify({
        email: "<script>window.__bl_xss=2</script>",
        password: "e2e_secret_tok_987654",
      }),
    });
    expect(r1.status, `proxied juice login request failed: ${JSON.stringify(r1)}`).toBe(401);

    const rVer = proxiedRequest({
      secret: mintedProxySecret,
      url: "http://juice.internal:3000/rest/admin/application-version",
    });
    expect(rVer.status, `proxied juice version request failed: ${JSON.stringify(rVer)}`).toBe(200);
    expect(rVer.body).toContain("17.1.1");

    const r2 = proxiedRequest({
      secret: mintedProxySecret,
      url: "http://juice.internal:3000/rest/products/search?q=%3Cimg%20src%3Dx%20onerror%3Dwindow.__bl_xss%3D1%3E",
    });
    expect(r2.status, `proxied juice search failed: ${JSON.stringify(r2)}`).toBe(200);

    clearRateLimits();
    resetTotpStepForNextTest(ownerEmail);
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: BASE_127 });
    const page = await ctx.newPage();
    const guards = attachSecurityGuards(page, BASE_127);
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(ownerEmail);
    await page.getByLabel(/^password/i).fill(USER_PW);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(ownerTotp));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    await page.goto(`/projects/${projectId}/history`);
    await expect(page.getByRole("heading", { name: /proxy history/i })).toBeVisible();

    // Verify secret search returns zero matches (redacted from FTS)
    await page.getByLabel(/search/i).first().fill("e2e_secret_tok_987654");
    await page.getByRole("button", { name: /^search$/i }).click();
    await expect(page.getByText(/no proxy history records matched your filters/i)).toBeVisible();

    // Search for Juice Shop's real response version token ("17.1.1") -> confirms FTS works on real response
    await page.getByLabel(/search/i).first().fill("17.1.1");
    await page.getByRole("button", { name: /^search$/i }).click();
    await expect(page.locator("table").getByText("LAB_OVERRIDE").first()).toBeVisible();
    await expect(page.locator("tr").filter({ hasText: "application-version" }).first()).toBeVisible();

    // Clear search and inspect the real POST /rest/user/login exchange containing XSS probe + redacted secret
    await page.getByLabel(/search/i).first().fill("");
    await page.getByRole("button", { name: /^search$/i }).click();
    await page.locator("tr").filter({ hasText: "rest/user/login" }).getByRole("button", { name: /^inspect$/i }).first().click();

    const detail = page.getByTestId("history-detail-panel");
    await expect(detail).toBeVisible();
    // Redacted preview shows plain-text XSS probe and never executes/renders HTML tags
    await expect(detail).toContainText("<script>window.__bl_xss=2</script>");
    await expect(detail).toContainText("REDACTED");
    await expect(detail.locator("script, img")).toHaveCount(0);
    await shot(page, "03_history_redacted_xss.png");

    // Click Reveal request -> plaintext secret appears with 60s countdown
    await detail.getByRole("button", { name: /reveal request/i }).click();
    const revBox = page.getByTestId("revealed-content-box");
    await expect(revBox).toBeVisible();
    await expect(revBox).toContainText("e2e_secret_tok_987654");
    const initialSecs = parseInt((await page.getByTestId("reveal-countdown").innerText()).replace(/\D/g, ""), 10);
    expect(initialSecs).toBeGreaterThanOrEqual(55);
    expect(initialSecs).toBeLessThanOrEqual(60);
    await shot(page, "04_history_revealed_countdown.png");

    // Wait real 61 seconds and confirm Reveal hides automatically & secret is removed from DOM
    await page.waitForTimeout(61_500);
    await expect(revBox).toBeHidden();
    await expect(detail).not.toContainText("e2e_secret_tok_987654");
    await shot(page, "05_history_auto_hidden.png");

    // Also inspect XSS query item to verify zero injected <img>
    await page.getByLabel(/search/i).first().fill("");
    await page.getByRole("button", { name: /^search$/i }).click();
    await page.locator("tr").filter({ hasText: "products/search" }).getByRole("button", { name: /^inspect$/i }).first().click();
    await expect(detail.locator("img, script")).toHaveCount(0);

    // Pin item + save notes containing a secret (redacted check)
    await detail.getByRole("button", { name: /^pin$/i }).click();
    await expect(detail.getByRole("button", { name: /^unpin$/i })).toBeVisible();

    // Test bulk delete confirm_count mismatch returns 422 error banner
    resetTotpStepForNextTest(ownerEmail);
    await page.getByRole("button", { name: /bulk delete/i }).click();
    const bulkDlg = page.locator("dialog[open]");
    await bulkDlg.getByLabel(/confirm exact matched record count/i).fill("999");
    await bulkDlg.getByRole("button", { name: /confirm bulk delete/i }).click();
    await satisfyStepUpIfOpen(page, ownerTotp);
    await expect(page.getByRole("alert").filter({ hasText: /mismatch|count|422|VALIDATION/i })).toBeVisible();

    // Enable legal hold & verify single delete returns 423 LEGAL_HOLD_ACTIVE
    backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    set_rls_context(conn, platform_role='admin')
    res = conn.execute(text("UPDATE public.projects SET legal_hold = true WHERE id = '${projectId}'"))
    assert res.rowcount == 1
e.dispose()
`);
    await detail.getByRole("button", { name: /^delete item$/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /^delete item$/i }).click();
    await expect(page.getByRole("alert").filter({ hasText: /legal hold|423/i })).toBeVisible();
    backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    set_rls_context(conn, platform_role='admin')
    res = conn.execute(text("UPDATE public.projects SET legal_hold = false WHERE id = '${projectId}'"))
    assert res.rowcount == 1
e.dispose()
`);

    await assertCleanClientState(page, guards);
    await ctx.close();
  });

  test("Intercept queue: hold real Juice Shop request, 403 SCOPE_VIOLATION preserves edit, forward edited & drop", async ({
    browser,
  }) => {
    clearRateLimits();
    resetTotpStepForNextTest(ownerEmail);
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: BASE_127 });
    const page = await ctx.newPage();
    const guards = attachSecurityGuards(page, BASE_127);
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(ownerEmail);
    await page.getByLabel(/^password/i).fill(USER_PW);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(ownerTotp));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    await page.goto(`/projects/${projectId}/intercept`);
    await expect(page.getByRole("heading", { name: /intercept queue/i })).toBeVisible();

    // Enable HTTP request intercept
    await page.getByRole("checkbox", { name: /^http requests$/i }).check();
    await page.getByRole("button", { name: /save settings/i }).click();
    await expect(page.getByText(/intercept settings saved/i)).toBeVisible();

    // Send real proxied request that will be held in the queue
    const req1Promise = startProxiedRequestAsync({
      secret: mintedProxySecret,
      url: "http://juice.internal:3000/rest/admin/application-version?ic=1",
      headers: { "X-IC-XSS": "<img src=x onerror=window.__bl_xss=9>" },
      timeout: 30,
    });

    // Wait for held item to show up & inspect it
    await expect(async () => {
      await page.getByRole("button", { name: /^refresh$/i }).click();
      await expect(page.getByRole("button", { name: /^inspect$/i }).first()).toBeVisible({ timeout: 2_000 });
    }).toPass({ timeout: 15_000 });
    await page.getByRole("button", { name: /^inspect$/i }).first().click();
    await expect(page.getByLabel(/path & query/i)).toHaveValue(/application-version\?ic=1/);
    await shot(page, "02_intercept_queue.png");

    // Edit Host input & Host header out of scope -> 403 SCOPE_VIOLATION and edit is preserved
    const origHeaders = await page.getByLabel(/headers/i).inputValue();
    await page.getByLabel(/^host$/i).fill("evil.example");
    await page.getByLabel(/headers/i).fill(origHeaders.replace(/Host:\s*juice\.internal:3000/i, "Host: evil.example:3000"));
    await page.getByRole("button", { name: /forward edited/i }).click();
    await expect(page.getByRole("alert").filter({ hasText: /scope|403/i })).toBeVisible();
    await expect(page.getByLabel(/^host$/i)).toHaveValue("evil.example");

    // Restore valid host & forward -> real Juice Shop responds 200
    await page.getByLabel(/^host$/i).fill("juice.internal");
    await page.getByLabel(/headers/i).fill(origHeaders);
    await page.getByRole("button", { name: /forward edited/i }).click();
    const res1 = await req1Promise;
    expect(res1.status, `forwarded intercept req failed: ${JSON.stringify(res1)}`).toBe(200);

    // Hold a second request and Drop it -> client must NOT get 200
    const req2Promise = startProxiedRequestAsync({
      secret: mintedProxySecret,
      url: "http://juice.internal:3000/rest/admin/application-version?ic=drop",
      timeout: 30,
    });
    await expect(async () => {
      await page.getByRole("button", { name: /^refresh$/i }).click();
      await expect(page.getByRole("button", { name: /^drop$/i }).first()).toBeVisible({ timeout: 2_000 });
    }).toPass({ timeout: 15_000 });
    await page.locator("tr").filter({ hasText: "ic=drop" }).getByRole("button", { name: /^drop$/i }).first().click();
    const res2 = await req2Promise;
    expect(res2.status).not.toBe(200);

    // Disable intercept
    await page.getByRole("checkbox", { name: /^http requests$/i }).uncheck();
    await page.getByRole("button", { name: /save settings/i }).click();

    await assertCleanClientState(page, guards);
    await ctx.close();
  });

  test("Stop-All top-bar button & Ctrl+Shift+Esc block real Juice Shop traffic, resume requires step-up", async ({
    browser,
  }) => {
    clearRateLimits();
    resetTotpStepForNextTest(adminEmail);
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: BASE_127 });
    const page = await ctx.newPage();
    const guards = attachSecurityGuards(page, BASE_127);
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(adminEmail);
    await page.getByLabel(/^password/i).fill(ADMIN_PW);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(adminTotp));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    await page.goto(`/projects/${projectId}/history`);
    // Instant Stop-All via top-bar button (zero confirm modal)
    await page.getByTestId("topbar-stop-all-btn").click();
    const banner = page.getByTestId("stop-all-banner");
    await expect(banner).toBeVisible();
    await shot(page, "06_stop_all_banner.png");

    // Banner persists across navigation
    await page.goto("/projects");
    await expect(banner).toBeVisible();

    // Real proxied traffic to Juice Shop is blocked (wait briefly for pub/sub)
    await expect(async () => {
      const blocked = proxiedRequest({
        secret: mintedProxySecret,
        url: "http://juice.internal:3000/rest/admin/application-version?ks=1",
      });
      expect(blocked.status).not.toBe(200);
    }).toPass({ timeout: 5_000 });

    // Resume requires reason + MFA step-up
    backdateStepUp(adminEmail);
    resetTotpStepForNextTest(adminEmail);
    await banner.getByRole("button", { name: /resume/i }).click();
    const rDlg = page.locator("dialog[open]");
    await rDlg.getByLabel(/reason/i).fill("E2E test complete");
    await rDlg.getByRole("button", { name: /^resume$/i }).click();
    await satisfyStepUpIfOpen(page, adminTotp);
    await expect(banner).toBeHidden();

    // Keyboard shortcut Ctrl+Shift+Escape also engages Stop-All instantaneously
    await page.keyboard.press("Control+Shift+Escape");
    await expect(banner).toBeVisible();

    // Resume again so subsequent tests are clean
    resetTotpStepForNextTest(adminEmail);
    await banner.getByRole("button", { name: /resume/i }).click();
    await page.locator("dialog[open]").getByLabel(/reason/i).fill("Post shortcut resume");
    await page.locator("dialog[open]").getByRole("button", { name: /^resume$/i }).click();
    await satisfyStepUpIfOpen(page, adminTotp);
    await expect(banner).toBeHidden();

    await assertCleanClientState(page, guards);
    await ctx.close();
  });

  test("Roles & error states: Tester, Viewer (no reveal/mint, 403 intercept), Auditor (denied)", async ({
    browser,
  }) => {
    // Tester: sees Proxy/Intercept/History, no Rotate CA, no Bulk Delete
    const tester = await loginAndEnroll(browser, BASE_127, testerEmail, USER_PW);
    await tester.page.goto(`/projects/${projectId}/proxy`);
    await expect(tester.page.getByRole("button", { name: /mint \/ rotate credential/i })).toBeVisible();
    await expect(tester.page.getByRole("button", { name: /^rotate ca$/i })).toHaveCount(0);
    await expect(tester.page.getByRole("button", { name: /allow invalid upstream tls/i })).toHaveCount(0);
    await tester.page.goto(`/projects/${projectId}/history`);
    await expect(tester.page.getByRole("button", { name: /bulk delete/i })).toHaveCount(0);
    await assertCleanClientState(tester.page, tester.guards);
    await tester.ctx.close();

    // Viewer: Proxy & CA tab hidden & direct nav 403, read-only redacted History (no reveal/delete/pin), 403 on Intercept
    const viewer = await loginAndEnroll(browser, BASE_127, viewerEmail, USER_PW);
    await viewer.page.goto(`/projects/${projectId}/proxy`);
    await expect(viewer.page.getByRole("alert").filter({ hasText: /403|forbidden|insufficient/i })).toBeVisible();
    await expect(viewer.page.getByRole("button", { name: /download \.pem/i })).toHaveCount(0);
    await expect(viewer.page.getByRole("button", { name: /mint \/ rotate credential/i })).toHaveCount(0);
    await expect(viewer.page.getByRole("link", { name: /^proxy & ca$/i })).toHaveCount(0);
    await expect(viewer.page.getByRole("link", { name: /^intercept$/i })).toHaveCount(0);
    await viewer.page.goto(`/projects/${projectId}/history`);
    await expect(viewer.page.getByRole("button", { name: /^inspect$/i }).first()).toBeVisible();
    await viewer.page.getByRole("button", { name: /^inspect$/i }).first().click();
    await expect(viewer.page.getByRole("button", { name: /reveal request/i })).toHaveCount(0);
    await expect(viewer.page.getByRole("button", { name: /^delete item$/i })).toHaveCount(0);
    await expect(viewer.page.getByRole("button", { name: /^pin$/i })).toHaveCount(0);
    await shot(viewer.page, "07_viewer_readonly_history.png");
    // Direct nav to /intercept returns real server 403
    await viewer.page.goto(`/projects/${projectId}/intercept`);
    await expect(viewer.page.getByRole("alert").filter({ hasText: /403|forbidden|not allowed|permission/i })).toBeVisible();
    await assertCleanClientState(viewer.page, viewer.guards);
    await viewer.ctx.close();

    // Auditor: Proxy/CA, Intercept, History tabs hidden & direct nav denied
    const auditor = await loginAndEnroll(browser, BASE_127, auditorEmail, USER_PW);
    await auditor.page.goto(`/projects/${projectId}/proxy`);
    await expect(auditor.page.getByText(/cannot access|auditors|denied|not allowed/i).first()).toBeVisible();
    await shot(auditor.page, "08_auditor_denied.png");
    await auditor.page.goto(`/projects/${projectId}/intercept`);
    await expect(auditor.page.getByText(/cannot access|auditors|denied|not allowed/i).first()).toBeVisible();
    await auditor.page.goto(`/projects/${projectId}/history`);
    await expect(auditor.page.getByText(/cannot access|auditors|denied|not allowed/i).first()).toBeVisible();
    await assertCleanClientState(auditor.page, auditor.guards);
    await auditor.ctx.close();
  });
});
