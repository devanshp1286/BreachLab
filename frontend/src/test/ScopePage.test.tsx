import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { ScopePage } from "../pages/ScopePage";

const PID = "11111111-1111-4111-8111-111111111111";

function mockJson(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("ScopePage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("warns and requires confirmation before saving widening scope changes", async () => {
    const user = userEvent.setup();
    let putCalled = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method || "GET";
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c1" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u1",
          email: "owner@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: true,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return mockJson({
          project_id: PID,
          slug: "alpha",
          name: "Alpha",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 2,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u1",
          created_at: "2026-12-01T00:00:00Z",
          project_role: "project_owner",
        });
      }
      if (url === `/api/v1/projects/${PID}/scope` && method === "GET") {
        return mockJson({
          project_id: PID,
          target_scope_version: 2,
          scope_hash: "a".repeat(64),
          rules: [
            {
              rule_id: "r1",
              rule_type: "include",
              scheme: "https",
              host_pattern: "app.example.com",
              ports: [443],
              path_prefix: "/",
            },
          ],
          active_lab_targets: [
            {
              target_id: "lt1",
              project_id: PID,
              label: "Lab Box",
              cidr: "10.20.0.10/32",
              ports: [8080],
              justification: "Training",
              expires_at: "2027-01-01T00:00:00Z",
              status: "active",
              effective_status: "active",
              lab_override: true,
              created_by: "u0",
              created_at: "2026-12-01T00:00:00Z",
              revoked_at: null,
            },
          ],
        });
      }
      if (url === `/api/v1/projects/${PID}/passthrough` && method === "GET") {
        return mockJson({ project_id: PID, passthrough_hash: "b".repeat(64), rules: [] });
      }
      if (url === `/api/v1/projects/${PID}/scope/preview-diff` && method === "POST") {
        return mockJson({
          project_id: PID,
          current_version: 2,
          candidate_version: 3,
          classification: "widening",
          invalidates_authorizations: true,
          affected_active_authorizations: 3,
          old_scope_hash: "a".repeat(64),
          new_scope_hash: "c".repeat(64),
          reasons: ["New host api.example.com added"],
          diff: { added: ["api.example.com"] },
        });
      }
      if (url === `/api/v1/projects/${PID}/scope` && method === "PUT") {
        putCalled += 1;
        return mockJson({
          project_id: PID,
          target_scope_version: 3,
          scope_hash: "c".repeat(64),
          classification: "widening",
          invalidated_authz_count: 3,
          rules: [],
          active_lab_targets: [],
        });
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <ScopePage projectId={PID} navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("LAB_OVERRIDE")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /^preview diff$/i }));
    await waitFor(() => {
      expect(screen.getByText(/saving it will invalidate/i)).toHaveTextContent("3");
      expect(screen.getAllByText("WIDENING").length).toBeGreaterThanOrEqual(1);
    });

    await user.click(screen.getByRole("button", { name: /^save scope$/i }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: /confirm scope widening/i })).toBeInTheDocument();
    });
    expect(putCalled).toBe(0);

    await user.click(screen.getByRole("button", { name: /save and invalidate authorizations/i }));
    await waitFor(() => {
      expect(putCalled).toBe(1);
      expect(screen.getByText(/3 active authorization\(s\) invalidated/i)).toBeInTheDocument();
    });
  });

  it("renders read-only scope table for Viewer without Save controls", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c2" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u2",
          email: "viewer@test.local",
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
          slug: "alpha",
          name: "Alpha",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u1",
          created_at: "2026-12-01T00:00:00Z",
          project_role: "viewer",
        });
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
      if (url === `/api/v1/projects/${PID}/passthrough`) {
        return mockJson({ project_id: PID, passthrough_hash: "b".repeat(64), rules: [] });
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <ScopePage projectId={PID} navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/active scope rules \(read-only\)/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /save scope/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /save pass-through/i })).toBeNull();
  });
});
