import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { AuthorizationsPage } from "../pages/AuthorizationsPage";

const PID = "22222222-2222-4222-8222-222222222222";
const AID = "33333333-3333-4333-8333-333333333333";

function mockJson(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const SAMPLE_AUTHZ = {
  authorization_id: AID,
  project_id: PID,
  target: [
    {
      rule_type: "include",
      scheme: "https",
      host_pattern: "app.example.com",
      ports: [443],
      path_prefix: "/",
    },
  ],
  approved_scope_version: 1,
  approved_scope_hash: "a".repeat(64),
  effective_scope_version: 1,
  effective_scope_hash: "a".repeat(64),
  requester_id: "u-tester",
  requester_role: "tester",
  approver_id: null,
  approver_email: null,
  approver_role: null,
  external_authorizer: null,
  start_at: "2026-12-01T00:00:00Z",
  expires_at: "2027-01-01T00:00:00Z",
  allowed_modes: ["proxy"],
  status: "pending",
  effective_status: "pending",
  expiring_7d: false,
  expiring_24h: false,
  revoked_at: null,
  revoked_by: null,
  revocation_reason: null,
  invalidated_at: null,
  invalidation_reason: null,
  superseded_by_id: null,
  evidence_count: 1,
  evidence: [
    {
      evidence_id: "ev-1",
      original_filename: "signed-roe.pdf",
      mime_type: "application/pdf",
      size_bytes: 1024,
      sha256_hex: "f".repeat(64),
      uploaded_by: "u-tester",
      uploaded_at: "2026-12-01T01:00:00Z",
    },
  ],
  created_at: "2026-12-01T00:00:00Z",
};

describe("AuthorizationsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("uploads evidence using FormData without overriding Content-Type to JSON", async () => {
    const user = userEvent.setup();
    let capturedInit: RequestInit | undefined;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c-t" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u-tester",
          email: "tester@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return mockJson({
          project_id: PID,
          slug: "beta",
          name: "Beta",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u-owner",
          created_at: "2026-12-01T00:00:00Z",
          project_role: "tester",
        });
      }
      if (url === `/api/v1/projects/${PID}/authorizations`) {
        return mockJson({ authorizations: [SAMPLE_AUTHZ] });
      }
      if (url === `/api/v1/projects/${PID}/scope`) {
        return mockJson({
          project_id: PID,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          rules: [],
          active_lab_targets: [],
        });
      }
      if (url === `/api/v1/projects/${PID}/authorizations/${AID}/evidence`) {
        capturedInit = init;
        return mockJson(SAMPLE_AUTHZ.evidence[0], 201);
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <AuthorizationsPage projectId={PID} navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("signed-roe.pdf")).toBeInTheDocument();
    });
    const fileInput = screen.getByLabelText(/evidence file/i) as HTMLInputElement;
    const file = new File(["%PDF-1.4 sample"], "roe2.pdf", { type: "application/pdf" });
    await user.upload(fileInput, file);
    await user.click(screen.getByRole("button", { name: /upload evidence/i }));

    await waitFor(() => {
      expect(capturedInit).toBeDefined();
    });
    expect(capturedInit?.body).toBeInstanceOf(FormData);
    const hdrs = capturedInit?.headers as Record<string, string>;
    expect(hdrs["Content-Type"]).toBeUndefined();
    expect(hdrs["X-CSRF-Token"]).toBe("c-t");
  });

  it("hides evidence files and download actions for Auditor role", async () => {
    const auditorAuthz = { ...SAMPLE_AUTHZ, evidence: undefined };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c-a" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u-aud",
          email: "auditor@test.local",
          platform_role: "auditor",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return mockJson({
          project_id: PID,
          slug: "beta",
          name: "Beta",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u-owner",
          created_at: "2026-12-01T00:00:00Z",
        });
      }
      if (url === `/api/v1/projects/${PID}/authorizations`) {
        return mockJson({ authorizations: [auditorAuthz] });
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <AuthorizationsPage projectId={PID} navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/evidence files are hidden for the auditor role/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /download/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /submit authorization/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /approve/i })).toBeNull();
  });
});
