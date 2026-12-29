import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const ROOT = path.resolve(import.meta.dirname, "../..");
const E2E_DB = process.env.E2E_DB || "breachlab_task12a_e2e";
const SCREENSHOT_DIR =
  process.env.E2E_SCREENSHOT_DIR ||
  "/home/mantra/.gemini/antigravity/brain/08c0badf-5c0e-495b-bc9b-c0986a752de7/e2e_screenshots";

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
  return execFileSync(
    "docker",
    ["compose", "exec", "-T", "-e", `POSTGRES_DB=${E2E_DB}`, "backend", "python", "-c", code],
    { cwd: ROOT, encoding: "utf-8" },
  ).trim();
}

function seedUser(email: string, password: string, platformRole: "admin" | "auditor" | "standard"): string {
  return backendPy(`
import uuid
from sqlalchemy import text
from app.config import Settings
from app.crypto.passwords import hash_password
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
uid = str(uuid.uuid4())
with e.begin() as conn:
    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, :ph, :rl, 'active')"),
                 {'id': uid, 'em': '${email}', 'ph': hash_password('${password}'), 'rl': '${platformRole}'})
e.dispose()
print(uid)
`);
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

function backdateIdle(email: string): void {
  backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.sessions SET last_seen_at = now() - interval '35 minutes' WHERE user_id = (SELECT id FROM public.users WHERE email = :em)"), {'em': '${email}'})
e.dispose()
`);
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

async function enrollAndEnter(
  page: import("@playwright/test").Page,
  email: string,
  password: string,
): Promise<string> {
  clearRateLimits();
  await page.goto("/login");
  await page.getByLabel(/email address/i).fill(email);
  await page.getByLabel(/^password/i).fill(password);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByRole("heading", { name: /set up mandatory mfa/i })).toBeVisible();
  const secret = (await page.locator("code").first().innerText()).trim();
  await page.getByLabel(/confirm 6-digit authenticator code/i).fill(totpNow(secret));
  await page.getByRole("button", { name: /enable mfa/i }).click();
  await expect(page.getByRole("heading", { name: /save your recovery codes/i })).toBeVisible();
  await page.getByLabel(/i have stored these recovery codes/i).check();
  await page.getByRole("button", { name: /continue to breachlab/i }).click();
  await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();
  return secret;
}

test.describe("Phase 1 Part A E2E (real stack)", () => {
  const pw = "StrongE2ePass-2026!";
  const adminEmail = "admin@e2e-t12a.local";
  const poEmail = "owner@e2e-t12a.local";
  const testerEmail = "tester@e2e-t12a.local";
  const viewerEmail = "viewer@e2e-t12a.local";
  const auditorEmail = "auditor@e2e-t12a.local";

  test.beforeAll(() => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    seedUser(adminEmail, pw, "admin");
    seedUser(poEmail, pw, "standard");
    seedUser(testerEmail, pw, "standard");
    seedUser(viewerEmail, pw, "standard");
    seedUser(auditorEmail, pw, "auditor");
  });

  test("full flow: CSP, login errors, local QR enroll, reload, step-up, legal-hold 423, RBAC, expiry", async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
    const page = await context.newPage();

    const cspViolations: string[] = [];
    const externalRequests: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && /content security policy/i.test(msg.text())) {
        cspViolations.push(msg.text());
      }
    });
    page.on("request", (req) => {
      const u = new URL(req.url());
      if (baseURL && u.origin !== new URL(baseURL).origin && !req.url().startsWith("data:")) {
        externalRequests.push(req.url());
      }
    });

    // 1. Strict CSP header & redirect to /login
    const navResp = await page.goto("/projects");
    const csp = navResp?.headers()["content-security-policy"] || "";
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("img-src 'self'");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
    await expect(page).toHaveURL(/\/login$/);

    // 2. Wrong password error state
    clearRateLimits();
    await page.getByLabel(/email address/i).fill(adminEmail);
    await page.getByLabel(/^password/i).fill("WrongPassword-999!");
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await expect(page.getByRole("alert")).toContainText("INVALID_CREDENTIALS");
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "01_login_error.png"), fullPage: true });

    // 3. Correct password -> mandatory MFA enrollment (local SVG QR, zero external requests)
    await page.getByLabel(/^password/i).fill(pw);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await expect(page.getByRole("heading", { name: /set up mandatory mfa/i })).toBeVisible();
    await expect(page.locator("svg[role='img'] rect")).not.toHaveCount(0);
    await expect(page.locator("img")).toHaveCount(0);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "02_mfa_enroll.png"), fullPage: true });

    // Enrollment-only session cannot navigate away to /projects
    await page.goto("/projects");
    await expect(page).toHaveURL(/\/mfa\/enroll$/);

    const adminSecret = (await page.locator("code").first().innerText()).trim();
    await page.getByLabel(/confirm 6-digit authenticator code/i).fill(totpNow(adminSecret));
    await page.getByRole("button", { name: /enable mfa/i }).click();
    await expect(page.getByRole("heading", { name: /save your recovery codes/i })).toBeVisible();
    await expect(page.locator("ul[aria-label='Single-use recovery codes'] li")).toHaveCount(10);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "03_recovery_codes.png"), fullPage: true });
    await page.getByLabel(/i have stored these recovery codes/i).check();
    await page.getByRole("button", { name: /continue to breachlab/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    // 4. Reload keeps session active with zero tokens in localStorage / sessionStorage
    await page.reload();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();
    const storageCounts = await page.evaluate(() => ({
      ls: window.localStorage.length,
      ss: window.sessionStorage.length,
    }));
    expect(storageCounts).toEqual({ ls: 0, ss: 0 });

    // 5. Admin creates a project
    await page.getByRole("button", { name: /create project/i }).click();
    await page.getByLabel(/project name/i).fill("Acme Core API");
    await page.getByLabel(/^slug$/i).fill("acme-core-api");
    await page.getByLabel(/description/i).fill("Primary Phase 1 assessment workspace");
    await page.locator("dialog[open]").getByRole("button", { name: /create project/i }).click();
    await expect(page.getByRole("heading", { name: "Acme Core API" })).toBeVisible();
    const projectUrl = page.url();

    // Add PO, Tester, Viewer
    for (const [email, role] of [
      [poEmail, "project_owner"],
      [testerEmail, "tester"],
      [viewerEmail, "viewer"],
    ] as const) {
      await page.getByLabel(/^user$/i).selectOption({ label: `${email} (standard)` });
      await page.getByLabel(/project role/i).selectOption(role);
      await page.getByRole("button", { name: /add member/i }).click();
      await expect(page.locator("table").getByText(email)).toBeVisible();
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "04_project_overview_admin.png"), fullPage: true });

    // 6. Force stale step-up -> placing legal hold triggers global StepUpModal!
    backdateStepUp(adminEmail);
    await page.getByLabel(/legal hold reason/i).fill("Pending audit review");
    await page.getByRole("button", { name: /place legal hold/i }).click();
    await expect(page.getByRole("heading", { name: /confirm your identity/i })).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "05_step_up_modal.png"), fullPage: true });
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(adminSecret, 1));
    await page.getByRole("button", { name: /verify & continue/i }).click();
    await expect(page.getByText(/legal hold active/i)).toBeVisible();

    // 7. Archive blocked with 423 LEGAL_HOLD_ACTIVE
    await page.getByRole("button", { name: /archive project/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /archive project/i }).click();
    await expect(page.locator("dialog[open]").getByRole("alert")).toContainText("LEGAL_HOLD_ACTIVE");
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "06_legal_hold_423.png"), fullPage: true });
    await page.locator("dialog[open]").getByRole("button", { name: /cancel/i }).click();

    // 8. Security & Sessions screen
    await page.getByRole("link", { name: /security & sessions/i }).click();
    await expect(page.getByRole("heading", { name: /security & sessions/i })).toBeVisible();
    await expect(page.getByRole("cell", { name: /fresh/i }).first()).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "07_security_sessions.png"), fullPage: true });

    // 9. Projects directory screenshot
    await page.getByRole("link", { name: /^projects$/i }).click();
    await expect(page.getByText("Acme Core API")).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "08_projects_admin.png"), fullPage: true });

    // 10. Session expiry redirect
    backdateIdle(adminEmail);
    await page.reload();
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole("status")).toContainText(/expired/i);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "09_session_expired.png"), fullPage: true });

    // 11. Role-based screens: Auditor, Viewer, Tester, Project Owner
    const auditorCtx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
    const auditorPage = await auditorCtx.newPage();
    await enrollAndEnter(auditorPage, auditorEmail, pw);
    await expect(auditorPage.getByRole("button", { name: /create project/i })).toHaveCount(0);
    await auditorPage.getByRole("link", { name: "Acme Core API" }).click();
    await expect(auditorPage.getByText(/auditor role provides read-only project metadata/i)).toBeVisible();
    await expect(auditorPage.getByRole("heading", { name: /^members$/i })).toHaveCount(0);
    await auditorPage.screenshot({ path: path.join(SCREENSHOT_DIR, "10_project_auditor.png"), fullPage: true });
    await auditorCtx.close();

    const viewerCtx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
    const viewerPage = await viewerCtx.newPage();
    await enrollAndEnter(viewerPage, viewerEmail, pw);
    await viewerPage.goto(projectUrl);
    await expect(viewerPage.getByRole("heading", { name: /^members$/i })).toBeVisible();
    await expect(viewerPage.getByRole("button", { name: /add member/i })).toHaveCount(0);
    await expect(viewerPage.getByRole("button", { name: /engage stop-all/i })).toHaveCount(0);
    await expect(viewerPage.getByRole("heading", { name: /proxy credentials/i })).toHaveCount(0);
    await viewerCtx.close();

    const testerCtx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
    const testerPage = await testerCtx.newPage();
    await enrollAndEnter(testerPage, testerEmail, pw);
    await testerPage.goto(projectUrl);
    await expect(testerPage.getByRole("button", { name: /engage stop-all/i })).toBeVisible();
    await expect(testerPage.getByRole("button", { name: /rotate \/ mint credential/i })).toBeVisible();
    await expect(testerPage.getByRole("button", { name: /add member/i })).toHaveCount(0);
    await expect(testerPage.getByRole("button", { name: /delete project/i })).toHaveCount(0);
    await testerPage.screenshot({ path: path.join(SCREENSHOT_DIR, "11_project_tester.png"), fullPage: true });
    await testerCtx.close();

    const poCtx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
    const poPage = await poCtx.newPage();
    await enrollAndEnter(poPage, poEmail, pw);
    await poPage.goto(projectUrl);
    await expect(poPage.getByRole("button", { name: /add member/i })).toBeVisible();
    await expect(poPage.getByRole("button", { name: /save settings/i })).toBeVisible();
    await expect(poPage.getByRole("button", { name: /place legal hold/i })).toHaveCount(0);
    await poCtx.close();

    // 12. Strict security invariants
    expect(cspViolations).toEqual([]);
    expect(externalRequests).toEqual([]);
    await context.close();
  });
});
