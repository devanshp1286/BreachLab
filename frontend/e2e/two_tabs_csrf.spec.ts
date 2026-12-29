import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { expect, test } from "@playwright/test";

const ROOT = path.resolve(import.meta.dirname, "../..");
const E2E_DB = process.env.E2E_DB || "breachlab_task12b_e2e";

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

test("reloading Tab B does not break CSRF-protected mutations in Tab A", async ({
  browser,
  baseURL,
}) => {
  const email = `twotab-${Date.now()}@e2e-t12b.local`;
  const pw = "TwoTabStrongPass-2026!";
  backendPy(`
import uuid
from sqlalchemy import text
from app.config import Settings
from app.crypto.passwords import hash_password
from app.db.session import DatabaseConfig, build_engine
s = Settings.load()
e = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '${E2E_DB}', s.postgres_user, s.postgres_password))
with e.begin() as conn:
    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, :ph, 'admin', 'active')"),
                 {'id': str(uuid.uuid4()), 'em': '${email}', 'ph': hash_password('${pw}')})
e.dispose()
`);

  const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
  const tabA = await context.newPage();
  const tabB = await context.newPage();

  // Sign in & enroll MFA in Tab A
  await tabA.goto("/login");
  await tabA.getByLabel(/email address/i).fill(email);
  await tabA.getByLabel(/^password/i).fill(pw);
  await tabA.getByRole("button", { name: /^sign in$/i }).click();
  await expect(tabA.getByRole("heading", { name: /set up mandatory mfa/i })).toBeVisible();
  const secret = (await tabA.locator("code").first().innerText()).trim();
  await tabA.getByLabel(/confirm 6-digit authenticator code/i).fill(totpNow(secret));
  await tabA.getByRole("button", { name: /enable mfa/i }).click();
  await expect(tabA.getByRole("heading", { name: /save your recovery codes/i })).toBeVisible();
  await tabA.getByLabel(/i have stored these recovery codes/i).check();
  await tabA.getByRole("button", { name: /continue to breachlab/i }).click();
  await expect(tabA.getByRole("heading", { name: /^projects$/i })).toBeVisible();

  // Open Tab B to the same app and reload it
  await tabB.goto("/projects");
  await expect(tabB.getByRole("heading", { name: /^projects$/i })).toBeVisible();
  await tabB.reload();
  await expect(tabB.getByRole("heading", { name: /^projects$/i })).toBeVisible();

  // Now perform a state-changing action in Tab A (which was NOT reloaded)
  await tabA.getByRole("button", { name: /create project/i }).click();
  const slug = `two-tab-${Date.now().toString().slice(-6)}`;
  await tabA.getByLabel(/project name/i).fill("Two Tab Workspace");
  await tabA.getByLabel(/^slug$/i).fill(slug);
  await tabA.locator("dialog[open]").getByRole("button", { name: /create project/i }).click();
  await expect(tabA.getByRole("heading", { name: "Two Tab Workspace" })).toBeVisible();

  // Verify zero tokens stored in localStorage/sessionStorage in either tab
  for (const p of [tabA, tabB]) {
    const counts = await p.evaluate(() => ({
      ls: window.localStorage.length,
      ss: window.sessionStorage.length,
    }));
    expect(counts).toEqual({ ls: 0, ss: 0 });
  }

  await context.close();
});
