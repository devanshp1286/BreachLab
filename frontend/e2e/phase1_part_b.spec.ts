import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import type { Browser, BrowserContext, Page } from "@playwright/test";

const ROOT = path.resolve(import.meta.dirname, "../..");
const E2E_DB = process.env.E2E_DB || "breachlab_task12b_e2e";
const SCREENSHOT_DIR =
  process.env.E2E_PART_B_SCREENSHOT_DIR ||
  "/home/mantra/.gemini/antigravity/brain/08c0badf-5c0e-495b-bc9b-c0986a752de7/e2e_screenshots_part_b";

fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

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

function seedUser(
  email: string,
  password: string,
  platformRole: "admin" | "auditor" | "standard",
): string {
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

function backdateField(email: string, exprSql: string): void {
  backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.sessions SET ${exprSql} WHERE user_id = (SELECT id FROM public.users WHERE email = :em)"), {'em': '${email}'})
e.dispose()
`);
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
      if (new URL(url).origin !== allowedOrigin) {
        externalRequests.push(url);
      }
    }
  });
  return { cspViolations, externalRequests };
}

async function assertCleanBrowserState(
  page: Page,
  guards: { cspViolations: string[]; externalRequests: string[] },
): Promise<void> {
  const storage = await page.evaluate(() => ({
    ls: window.localStorage.length,
    ss: window.sessionStorage.length,
  }));
  expect(storage).toEqual({ ls: 0, ss: 0 });
  expect(guards.cspViolations).toEqual([]);
  expect(guards.externalRequests).toEqual([]);
}

async function openContextWithPage(
  browser: Browser,
  baseURL: string,
): Promise<{
  context: BrowserContext;
  page: Page;
  guards: { cspViolations: string[]; externalRequests: string[] };
}> {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    baseURL,
    acceptDownloads: true,
  });
  const page = await context.newPage();
  const guards = attachSecurityGuards(page, baseURL);
  return { context, page, guards };
}

async function enrollAndEnter(
  page: Page,
  email: string,
  password: string,
): Promise<{ secret: string; recoveryCodes: string[] }> {
  clearRateLimits();
  await page.goto("/login");
  await page.getByLabel(/email address/i).fill(email);
  await page.getByLabel(/^password/i).fill(password);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByRole("heading", { name: /set up mandatory mfa/i })).toBeVisible();
  const secret = (await page.locator("code").first().innerText()).trim();
  await page.getByLabel(/confirm 6-digit authenticator code/i).fill(totpNow(secret, -1));
  await page.getByRole("button", { name: /enable mfa/i }).click();
  await expect(page.getByRole("heading", { name: /save your recovery codes/i })).toBeVisible();
  const codeItems = await page.locator("main ul li").allInnerTexts();
  await page.getByLabel(/i have stored these recovery codes/i).check();
  await page.getByRole("button", { name: /continue to breachlab/i }).click();
  await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();
  return { secret, recoveryCodes: codeItems.map((c) => c.trim()) };
}

async function createProjectViaUi(page: Page, name: string, slug: string): Promise<string> {
  await page.goto("/projects");
  await page.getByRole("button", { name: /create project/i }).click();
  await page.getByLabel(/project name/i).fill(name);
  await page.getByLabel(/^slug$/i).fill(slug);
  await page.locator("dialog[open]").getByRole("button", { name: /create project/i }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();
  const match = /\/projects\/([0-9a-f-]{36})/i.exec(page.url());
  expect(match).not.toBeNull();
  return match![1];
}

async function addMemberViaUi(
  page: Page,
  projectId: string,
  userEmail: string,
  role: "project_owner" | "tester" | "viewer",
): Promise<void> {
  await page.goto(`/projects/${projectId}`);
  const select = page.getByLabel(/^user$/i);
  const optionVal = await select.locator("option", { hasText: userEmail }).getAttribute("value");
  expect(optionVal).toBeTruthy();
  await select.selectOption(optionVal!);
  await page.getByLabel(/project role/i).selectOption(role);
  await page.getByRole("button", { name: /add member/i }).click();
  await expect(page.getByText(/member added to project/i)).toBeVisible();
}

function makeFakePdf(): Buffer {
  return Buffer.from(
    "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n",
    "ascii",
  );
}

test.describe("Task 12 Part B — Role, Security, and Workflow E2E", () => {
  test.describe.configure({ mode: "serial" });

  const suffix = Date.now().toString().slice(-6);
  const adminEmail = `admin-${suffix}@e2e-t12b.local`;
  const admin2Email = `admin2-${suffix}@e2e-t12b.local`;
  const ownerEmail = `owner-${suffix}@e2e-t12b.local`;
  const testerEmail = `tester-${suffix}@e2e-t12b.local`;
  const viewerEmail = `viewer-${suffix}@e2e-t12b.local`;
  const auditorEmail = `auditor-${suffix}@e2e-t12b.local`;
  const pass = "StrongPartBPass-2026!";

  let projectId = "";
  let otherProjectId = "";
  let adminSecret = "";
  let ownerSecret = "";
  let testerSecret = "";
  let viewerSecret = "";
  let auditorSecret = "";
  let admin2Id = "";
  let sharedTesterAuthzId = "";

  test("Admin: sole-admin LAST_ADMIN protection, user creation, and project setup", async ({
    browser,
    baseURL,
  }) => {
    seedUser(adminEmail, pass, "admin");
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    const enrolled = await enrollAndEnter(page, adminEmail, pass);
    adminSecret = enrolled.secret;

    await page.goto("/admin/users");
    await expect(page.getByRole("heading", { name: /users & kill switch/i })).toBeVisible();

    // Sole active Admin disable must be blocked with 409 LAST_ADMIN
    // Ensure no other active admins exist right now in E2E DB from prior runs
    backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.users SET status = 'disabled' WHERE platform_role = 'admin' AND email <> :em"), {'em': '${adminEmail}'})
e.dispose()
`);

    await page.getByRole("button", { name: new RegExp(`disable ${adminEmail}`, "i") }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /^disable user$/i }).click();
    await expect(page.locator("dialog[open]").getByRole("alert")).toContainText("LAST_ADMIN");
    await page.locator("dialog[open]").getByRole("button", { name: /cancel/i }).click();

    // Create second Admin via UI (proves Admin user creation + step-up already fresh)
    await page.getByLabel(/^email$/i).fill(admin2Email);
    await page.getByLabel(/initial password/i).fill(pass);
    await page.getByLabel(/^platform role$/i).selectOption("admin");
    await page.getByRole("button", { name: /create user/i }).click();
    await expect(page.getByText(new RegExp(`created user ${admin2Email}`, "i"))).toBeVisible();

    // Seed remaining role accounts & create two isolated projects
    admin2Id = backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    print(conn.execute(text("SELECT id FROM public.users WHERE email = :em"), {'em': '${admin2Email}'}).scalar_one())
e.dispose()
`);
    seedUser(ownerEmail, pass, "standard");
    seedUser(testerEmail, pass, "standard");
    seedUser(viewerEmail, pass, "standard");
    seedUser(auditorEmail, pass, "auditor");

    projectId = await createProjectViaUi(page, "Part B Primary", `partb-main-${suffix}`);
    otherProjectId = await createProjectViaUi(page, "Part B Isolated", `partb-iso-${suffix}`);

    await addMemberViaUi(page, projectId, ownerEmail, "project_owner");
    await addMemberViaUi(page, projectId, testerEmail, "tester");
    await addMemberViaUi(page, projectId, viewerEmail, "viewer");

    // Global Stop-All (immediate, no step-up) and Resume (reason + step-up)
    await page.goto("/admin/users");
    await page.getByRole("button", { name: /engage global stop-all/i }).click();
    await expect(page.getByText("GLOBAL STOP-ALL ACTIVE")).toBeVisible();
    await page.getByLabel(/resume reason/i).fill("E2E verification complete");
    await page.getByRole("button", { name: /resume global traffic/i }).click();
    await expect(page.getByText("Global traffic active")).toBeVisible();

    // Initiate dual-control MFA reset for Admin 2 (self-approval must be disabled)
    await page.getByRole("button", { name: new RegExp(`reset mfa for ${admin2Email}`, "i") }).click();
    await page.getByLabel(/ticket reference/i).fill(`INC-${suffix}`);
    await page.getByLabel(/reason \(recorded in audit log\)/i).fill("Lost authenticator device");
    await page.locator("dialog[open]").getByRole("button", { name: /create reset request/i }).click();
    await expect(page.getByText(new RegExp(`dual-control mfa reset request created`, "i"))).toBeVisible();
    await expect(page.getByText(/2nd admin required/i)).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "01_admin_users.png"), fullPage: true });

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Admin: scope rules, public-suffix wildcard rejection, pass-through, and lab targets", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    await enrollAndEnter(page, admin2Email, pass);
    // Log in as primary Admin using fresh session? No, admin2 is an active Admin too!
    expect(admin2Id).toBeTruthy();

    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByRole("heading", { name: /target scope & pass-through/i })).toBeVisible();

    // Wildcard on public suffix (*.co.uk) must be rejected (422)
    await page.getByRole("button", { name: /add scope rule/i }).click();
    await page.getByLabel(/host \/ wildcard \/ cidr/i).fill("*.co.uk");
    await page.getByRole("button", { name: /^preview diff$/i }).click();
    await expect(page.getByRole("alert")).toContainText("VALIDATION_ERROR");

    // Add valid scope rule and save
    await page.getByLabel(/host \/ wildcard \/ cidr/i).fill("app.example.com");
    await page.getByRole("button", { name: /^preview diff$/i }).click();
    await expect(page.getByText(/saving it will invalidate/i)).toBeVisible();
    await page.getByRole("button", { name: /^save scope$/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /save and invalidate/i }).click();
    await expect(page.getByText(/scope updated to v\d+/i)).toBeVisible();

    // Pass-through rule with warning dialog
    await page.getByRole("button", { name: /add pass-through rule/i }).click();
    await page.getByLabel(/host pattern #1/i).fill("pin.example.com");
    await page.getByLabel(/^justification$/i).fill("Pinned TLS upstream");
    await page.getByRole("button", { name: /save pass-through rules/i }).click();
    await expect(page.getByRole("heading", { name: /update pass-through rules/i })).toBeVisible();
    await page.locator("dialog[open]").getByRole("button", { name: /update pass-through rules/i }).click();
    await expect(page.getByText(/pass-through rules updated/i)).toBeVisible();

    // Admin Lab Targets: metadata IP blocked, RFC1918 lab override allowed + edit + revoke
    await page.goto("/admin/lab-targets");
    const labForm = page.locator("section[aria-labelledby='add-lab-heading']");
    await labForm.getByLabel(/^project$/i).selectOption(projectId);
    await labForm.getByLabel(/^label$/i).fill("Blocked Meta");
    await labForm.getByLabel(/^cidr$/i).fill("169.254.169.254/32");
    await labForm.getByLabel(/^ports \(csv\)$/i).fill("80");
    await labForm.getByLabel(/^justification$/i).fill("Should be blocked");
    await labForm.getByRole("button", { name: /add lab target/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /add lab target/i }).click();
    await expect(page.locator("dialog[open]").getByRole("alert")).toBeVisible();
    await page.locator("dialog[open]").getByRole("button", { name: /cancel/i }).click();

    await labForm.getByLabel(/^label$/i).fill("Isolated Lab");
    await labForm.getByLabel(/^cidr$/i).fill("10.200.0.10/32");
    await labForm.getByLabel(/^ports \(csv\)$/i).fill("8080");
    await labForm.getByLabel(/^justification$/i).fill("Authorized training lab");
    await labForm.getByRole("button", { name: /add lab target/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /add lab target/i }).click();
    await expect(page.getByText(/lab target "Isolated Lab" added/i)).toBeVisible();
    await expect(page.getByText("LAB_OVERRIDE").first()).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "02_admin_lab_targets.png"), fullPage: true });

    // Edit lab target then revoke with confirmation warning
    await page.getByRole("button", { name: /edit lab target isolated lab/i }).click();
    await page.locator("dialog[open]").getByLabel(/^label$/i).fill("Isolated Lab v2");
    await page.locator("dialog[open]").getByRole("button", { name: /save changes/i }).click();
    await expect(page.getByText(/lab target "Isolated Lab v2" updated/i)).toBeVisible();

    await page.getByRole("button", { name: /revoke lab target isolated lab v2/i }).click();
    await expect(page.getByText(/irreversible action/i)).toBeVisible();
    await page.locator("dialog[open]").getByRole("button", { name: /revoke lab target/i }).click();
    await expect(page.getByText(/revoked lab target/i)).toBeVisible();

    // Screenshot scope page with pass-through rules (wait for full load first)
    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByRole("heading", { name: /target scope & pass-through/i })).toBeVisible();
    await expect(page.getByLabel(/host pattern #1/i)).toHaveValue("pin.example.com");
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "03_scope_page.png"), fullPage: true });

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Tester: submit authorization, reject bad magic bytes, upload and download PDF evidence", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    testerSecret = (await enrollAndEnter(page, testerEmail, pass)).secret;

    await page.goto(`/projects/${projectId}/authorizations`);
    await page.getByRole("button", { name: /prefill from current scope/i }).click();
    await page.getByLabel(/external authorizer name/i).fill("Jane Client");
    await page.getByRole("button", { name: /submit authorization/i }).click();
    await expect(page.getByText(/authorization request submitted/i)).toBeVisible();

    // Record authorization ID from page
    const authzShort = (await page.locator("article span.bl-mono").first().innerText()).trim();
    expect(authzShort.length).toBeGreaterThanOrEqual(8);
    sharedTesterAuthzId = authzShort;

    // Upload fake PDF (wrong magic bytes) -> rejected with 422
    const fileInput = page.locator("input[type='file']").first();
    await fileInput.setInputFiles({
      name: "not-really.pdf",
      mimeType: "application/pdf",
      buffer: Buffer.from("plain text pretending to be PDF"),
    });
    await page.getByRole("button", { name: /upload evidence/i }).first().click();
    await expect(page.getByRole("alert")).toBeVisible();

    // Upload valid PDF -> encrypted & listed
    await fileInput.setInputFiles({
      name: "roe-signed.pdf",
      mimeType: "application/pdf",
      buffer: makeFakePdf(),
    });
    await page.getByRole("button", { name: /upload evidence/i }).first().click();
    await expect(page.getByText("roe-signed.pdf", { exact: true })).toBeVisible();

    // Download valid PDF
    const dlPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: /^download$/i }).first().click();
    const dl = await dlPromise;
    expect(dl.suggestedFilename()).toContain("roe-signed.pdf");

    // Denied routes: project audit & admin users
    await page.goto(`/projects/${projectId}/audit`);
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");
    await page.goto("/admin/users");
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");

    // Read-only scope
    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByText(/active scope rules \(read-only\)/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /save scope/i })).toHaveCount(0);

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Project Owner: approve, widen invalidation warning, reject/revoke warnings, and project audit", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    ownerSecret = (await enrollAndEnter(page, ownerEmail, pass)).secret;

    await page.goto(`/projects/${projectId}/authorizations`);
    await expect(page.getByText(sharedTesterAuthzId).first()).toBeVisible();
    // Approve Tester's pending authorization
    await page.getByRole("button", { name: /^approve$/i }).first().click();
    await expect(page.getByRole("status").filter({ hasText: /approved\./i })).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "04_authorizations_active.png"), fullPage: true });

    // Submit a second authz as Owner, then reject it with irreversible warning dialog
    await page.getByRole("button", { name: /prefill from current scope/i }).click();
    await page.getByRole("button", { name: /submit authorization/i }).click();
    await expect(page.getByRole("status").filter({ hasText: /authorization request submitted/i })).toBeVisible();
    await page.getByRole("button", { name: /^reject$/i }).first().click();
    await expect(page.locator("dialog[open]").getByText(/rejecting this authorization is permanent/i)).toBeVisible();
    await page.locator("dialog[open]").getByLabel(/reason/i).fill("Superseded request");
    await page.locator("dialog[open]").getByRole("button", { name: /reject authorization/i }).click();
    await expect(page.getByRole("status").filter({ hasText: /authorization rejected/i })).toBeVisible();

    // Revoke the active authorization with irreversible <= 5 s warning dialog
    await page.getByRole("button", { name: /^revoke$/i }).first().click();
    await expect(page.locator("dialog[open]").getByText(/terminates affected live proxy and websocket connections within 5 seconds/i)).toBeVisible();
    await page.locator("dialog[open]").getByLabel(/reason/i).fill("Assessment paused");
    await page.locator("dialog[open]").getByRole("button", { name: /revoke authorization/i }).click();
    await expect(page.getByRole("status").filter({ hasText: /authorization revoked/i })).toBeVisible();

    // Project audit log is visible to Project Owner
    await page.goto(`/projects/${projectId}/audit`);
    await expect(page.getByText(/authz\.revoked/i).first()).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "05_project_audit.png"), fullPage: true });

    // Admin console denied to Project Owner
    await page.goto("/admin/users");
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Viewer: read-only scope and authorizations with no mutation or download buttons", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    viewerSecret = (await enrollAndEnter(page, viewerEmail, pass)).secret;

    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByText(/active scope rules \(read-only\)/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /save scope/i })).toHaveCount(0);

    await page.goto(`/projects/${projectId}/authorizations`);
    await expect(page.getByText("roe-signed.pdf", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^download$/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /submit authorization/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^approve$/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^revoke$/i })).toHaveCount(0);

    await page.goto(`/projects/${projectId}/audit`);
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");
    await page.goto("/admin/users");
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Auditor: global audit verify/export, authz metadata only, denied scope/users", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    auditorSecret = (await enrollAndEnter(page, auditorEmail, pass)).secret;

    await page.goto("/admin/audit");
    await expect(page.getByRole("heading", { name: /global audit log/i })).toBeVisible();
    await page.getByRole("button", { name: /verify chain integrity/i }).click();
    await expect(page.getByText("OK", { exact: true })).toBeVisible();

    const dlPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: /export audit bundle/i }).click();
    const dl = await dlPromise;
    expect(dl.suggestedFilename()).toMatch(/^breachlab-audit-export-.*\.json$/);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "06_admin_audit.png"), fullPage: true });

    await page.goto(`/projects/${projectId}/authorizations`);
    await expect(page.getByText(/evidence files are hidden for the auditor role/i).first()).toBeVisible();
    await expect(page.getByRole("button", { name: /^download$/i })).toHaveCount(0);

    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");
    await page.goto("/admin/users");
    await expect(page.getByRole("alert")).toContainText("FORBIDDEN");

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("MFA verify challenge: wrong TOTP rejected, valid TOTP and recovery code login succeed", async ({
    browser,
    baseURL,
  }) => {
    const mfaEmail = `mfachk-${suffix}@e2e-t12b.local`;
    seedUser(mfaEmail, pass, "standard");
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    const { secret, recoveryCodes } = await enrollAndEnter(page, mfaEmail, pass);
    await page.getByRole("button", { name: /sign out/i }).click();
    await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();

    // Login -> /mfa/verify, wrong code first, then valid TOTP (different step if needed)
    clearRateLimits();
    await page.getByLabel(/email address/i).fill(mfaEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await expect(page.getByRole("heading", { name: /verify mfa/i })).toBeVisible();

    await page.getByLabel(/6-digit authenticator code/i).fill("000000");
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("alert")).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, "07_mfa_verify_error.png"), fullPage: true });

    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(secret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    // Recovery code login
    await page.getByRole("button", { name: /sign out/i }).click();
    clearRateLimits();
    await page.getByLabel(/email address/i).fill(mfaEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await expect(page.getByRole("heading", { name: /verify mfa/i })).toBeVisible();
    await page.getByRole("button", { name: /use a recovery code/i }).click();
    await page.getByLabel(/recovery code/i).fill(recoveryCodes[0]);
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Security & Sessions: banners, password change, recovery code regen, and session revocation", async ({
    browser,
    baseURL,
  }) => {
    const secEmail = `sec-${suffix}@e2e-t12b.local`;
    const newPass = "RotatedPartBPass-2026!";
    seedUser(secEmail, pass, "standard");
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    await enrollAndEnter(page, secEmail, pass);

    // Force mfa_reset_banner + low recovery codes (< 3)
    backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("UPDATE public.users SET mfa_reset_banner = true WHERE email = :em"), {'em': '${secEmail}'})
    conn.execute(text("UPDATE public.recovery_codes SET used_at = now() WHERE user_id = (SELECT id FROM public.users WHERE email = :em) AND id NOT IN (SELECT id FROM public.recovery_codes WHERE user_id = (SELECT id FROM public.users WHERE email = :em) LIMIT 2)"), {'em': '${secEmail}'})
e.dispose()
`);
    await page.reload();
    await expect(page.getByText(/your mfa configuration was recently reset/i)).toBeVisible();
    await expect(page.getByText(/low recovery codes/i)).toBeVisible();

    await page.goto("/account/security");
    await page.getByRole("button", { name: /regenerate recovery codes/i }).click();
    await expect(page.getByText(/save these codes now/i)).toBeVisible();

    await page.getByLabel(/current password/i).fill(pass);
    await page.getByLabel(/^new password/i).fill(newPass);
    await page.getByRole("button", { name: /update password/i }).click();
    await expect(page.getByText(/password (changed|updated)/i)).toBeVisible();

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Security & Sessions: revoking a single non-current session invalidates only that session", async ({
    browser,
    baseURL,
  }) => {
    const revEmail = `singlerev-${suffix}@e2e-t12b.local`;
    seedUser(revEmail, pass, "standard");
    const { context: ctx1, page: p1, guards: g1 } = await openContextWithPage(browser, baseURL!);
    const { secret } = await enrollAndEnter(p1, revEmail, pass);

    // Open a second independent session (separate browser context)
    const { context: ctx2, page: p2, guards: g2 } = await openContextWithPage(browser, baseURL!);
    clearRateLimits();
    await p2.goto("/login");
    await p2.getByLabel(/email address/i).fill(revEmail);
    await p2.getByLabel(/^password/i).fill(pass);
    await p2.getByRole("button", { name: /^sign in$/i }).click();
    await expect(p2.getByRole("heading", { name: /verify mfa/i })).toBeVisible();
    await p2.getByLabel(/6-digit authenticator code/i).fill(totpNow(secret, 0));
    await p2.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(p2.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    // In session 1, verify 2 active sessions exist and revoke ONLY the non-current session
    await p1.goto("/account/security");
    await expect(p1.locator("table tbody tr")).toHaveCount(2);
    await p1.getByRole("button", { name: /^revoke$/i }).first().click();
    await expect(p1.locator("table tbody tr")).toHaveCount(1);
    await expect(p1.getByText("Current", { exact: true })).toBeVisible();

    // Session 2 must now be invalidated on its next in-app request and redirected to /login
    await p2.getByRole("link", { name: /security & sessions/i }).click();
    await expect(p2).toHaveURL(/\/login$/);
    await expect(p2.getByRole("heading", { name: /sign in/i })).toBeVisible();
    await expect(p2.getByRole("status")).toContainText(/no longer active|expired|sign in/i);

    await assertCleanBrowserState(p1, g1);
    await assertCleanBrowserState(p2, g2);
    await ctx1.close();
    await ctx2.close();
  });

  test("Session expiry: idle timeout redirects to login", async ({ browser, baseURL }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    clearRateLimits();
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(viewerEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(viewerSecret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    backdateField(viewerEmail, "last_seen_at = now() - interval '35 minutes'");
    await page.goto("/account/security");
    await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
    await expect(page.getByRole("status")).toContainText(/expired|inactivity|lifetime/i);

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Session expiry: absolute 12-hour lifetime redirects to login", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    clearRateLimits();
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(auditorEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(auditorSecret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    backdateField(
      auditorEmail,
      "created_at = now() - interval '13 hours', last_seen_at = now(), expires_at = now() - interval '1 minute'",
    );
    await page.goto("/admin/audit");
    await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
    await expect(page.getByRole("status")).toContainText(/expired|inactivity|lifetime/i);

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Step-up modal: wrong MFA code fails cleanly, valid code retries and completes action", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    clearRateLimits();
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(ownerEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(ownerSecret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    // Engage project Stop-All (no step-up), then backdate step_up_at and try Resume
    await page.goto(`/projects/${projectId}`);
    await page.getByRole("button", { name: /engage stop-all/i }).click();
    await expect(page.getByText(/project stop-all engaged/i)).toBeVisible();

    backdateField(ownerEmail, "step_up_at = now() - interval '20 minutes'");
    await page.getByLabel(/reason to resume/i).fill("Step-up retry test");
    await page.getByRole("button", { name: /resume project/i }).click();

    await expect(page.getByRole("heading", { name: /confirm your identity/i })).toBeVisible();
    await page.getByLabel(/6-digit authenticator code/i).fill("000000");
    await page.locator("dialog[open]").getByRole("button", { name: /verify & continue/i }).click();
    await expect(page.locator("dialog[open]").getByRole("alert")).toBeVisible();

    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(ownerSecret, 1));
    await page.locator("dialog[open]").getByRole("button", { name: /verify & continue/i }).click();
    await expect(page.getByText(/project stop-all resumed/i)).toBeVisible();

    await assertCleanBrowserState(page, guards);
    await context.close();
  });

  test("Error states: cross-project 404, stale scope 409, legal hold 423, lockout, and 503 banner", async ({
    browser,
    baseURL,
  }) => {
    const { context, page, guards } = await openContextWithPage(browser, baseURL!);
    clearRateLimits();
    await page.goto("/login");
    await page.getByLabel(/email address/i).fill(testerEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(testerSecret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    // Cross-project 404
    await page.goto(`/projects/${otherProjectId}`);
    await expect(page.getByRole("heading", { name: /project not found/i })).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("NOT_FOUND");

    // Simulated 503 backend outage banner
    await page.route("**/api/v1/projects", async (route) => {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({
          error_code: "SERVICE_UNAVAILABLE",
          message: "Database temporarily unavailable.",
          retryable: true,
        }),
      });
    });
    await page.goto("/projects");
    await expect(page.getByRole("alert")).toContainText("SERVICE_UNAVAILABLE");
    await page.unroute("**/api/v1/projects");

    // Sign in as Admin to test 409 SCOPE_VERSION_CONFLICT & 423 LEGAL_HOLD_ACTIVE
    await page.getByRole("button", { name: /sign out/i }).click();
    clearRateLimits();
    await page.getByLabel(/email address/i).fill(adminEmail);
    await page.getByLabel(/^password/i).fill(pass);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await page.getByLabel(/6-digit authenticator code/i).fill(totpNow(adminSecret, 0));
    await page.getByRole("button", { name: /verify & sign in/i }).click();
    await expect(page.getByRole("heading", { name: /^projects$/i })).toBeVisible();

    await page.goto(`/projects/${projectId}/scope`);
    await expect(page.getByRole("heading", { name: /target scope & pass-through/i })).toBeVisible();
    // Bump target_scope_version behind the UI's back (using admin RLS context)
    backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    set_rls_context(conn, platform_role='admin')
    res = conn.execute(text("UPDATE public.projects SET target_scope_version = target_scope_version + 1 WHERE id = :pid"), {'pid': '${projectId}'})
    assert res.rowcount == 1, f'Expected 1 row updated, got {res.rowcount}'
e.dispose()
`);
    await page.getByRole("button", { name: /^save scope$/i }).click();
    await expect(page.getByRole("alert")).toContainText("SCOPE_VERSION_CONFLICT");
    await expect(page.getByRole("button", { name: /reload latest scope/i })).toBeVisible();

    // Place legal hold and confirm 423 LEGAL_HOLD_ACTIVE on archive
    await page.goto(`/projects/${projectId}`);
    await page.getByLabel(/legal hold reason/i).fill("Litigation hold");
    await page.getByRole("button", { name: /place legal hold/i }).click();
    await expect(page.getByText(/legal hold placed/i)).toBeVisible();
    await page.getByRole("button", { name: /archive project/i }).click();
    await page.locator("dialog[open]").getByRole("button", { name: /archive project/i }).click();
    await expect(page.locator("dialog[open]").getByRole("alert")).toContainText("LEGAL_HOLD_ACTIVE");
    await page.locator("dialog[open]").getByRole("button", { name: /cancel/i }).click();

    // Account lockout message after repeated wrong passwords on a fresh account
    const lockEmail = `lock-${suffix}@e2e-t12b.local`;
    seedUser(lockEmail, pass, "standard");
    await page.getByRole("button", { name: /sign out/i }).click();
    clearRateLimits();
    for (let i = 0; i < 6; i += 1) {
      await page.getByLabel(/email address/i).fill(lockEmail);
      await page.getByLabel(/^password/i).fill("WrongPass-9999!");
      await page.getByRole("button", { name: /^sign in$/i }).click();
      await expect(page.getByRole("alert")).toBeVisible();
    }
    const lockedUntil = backendPy(`
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    print(conn.execute(text("SELECT locked_until IS NOT NULL FROM public.users WHERE email = :em"), {'em': '${lockEmail}'}).scalar_one())
e.dispose()
`);
    expect(lockedUntil).toBe("True");

    await assertCleanBrowserState(page, guards);
    await context.close();
  });
});
