import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { AdminAuditPage } from "../pages/AdminAuditPage";
import { AdminUsersPage } from "../pages/AdminUsersPage";
import { AdminLabTargetsPage } from "../pages/AdminLabTargetsPage";

function mockJson(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Audit and Admin pages", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders HTML-like audit metadata safely as text and displays verify results", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c-ad" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u-admin",
          email: "admin@test.local",
          platform_role: "admin",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: true,
        });
      }
      if (url.startsWith("/api/v1/audit/events")) {
        return mockJson({
          events: [
            {
              event_id: "ev1",
              seq_no: 7,
              occurred_at: "2026-12-20T12:00:00Z",
              actor_user_id: "u-admin",
              service_id: null,
              actor_role: "admin",
              actor_ip: "127.0.0.1",
              user_agent: "vitest",
              session_id_hash: null,
              project_id: null,
              action: "lab_target.added",
              target_resource_type: "lab_target",
              target_resource_id: "lt-1",
              outcome: "success",
              reason_code: "ADDED",
              lab_override: true,
              suppressed_count: 0,
              metadata: { label: "<img src=x onerror=alert(1)>" },
            },
          ],
          offset: 0,
        });
      }
      if (url === "/api/v1/projects") return mockJson({ projects: [] });
      if (url === "/api/v1/audit/verify") {
        return mockJson({
          integrity_status: "OK",
          checked_count: 7,
          head_seq_no: 7,
          head_event_hash: "d".repeat(64),
          first_invalid_seq_no: null,
          failure_reason: null,
        });
      }
      return mockJson({}, 404);
    });

    const { container } = render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <AdminAuditPage navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("LAB_OVERRIDE")).toBeInTheDocument();
      expect(screen.getByText(/<img src=x onerror=alert\(1\)>/i)).toBeInTheDocument();
    });
    expect(container.querySelector("img")).toBeNull();

    await user.click(screen.getByRole("button", { name: /verify chain integrity/i }));
    await waitFor(() => {
      expect(screen.getByText("OK")).toBeInTheDocument();
      expect(screen.getByText(/checked 7 event/i)).toBeInTheDocument();
    });
  });

  it("blocks self-approval of dual-control MFA resets and shows LAST_ADMIN error", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c-ad2" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u-admin",
          email: "admin@test.local",
          platform_role: "admin",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: true,
        });
      }
      if (url === "/api/v1/admin/users") {
        return mockJson({
          users: [
            {
              user_id: "u-admin",
              email: "admin@test.local",
              platform_role: "admin",
              status: "active",
              mfa_enrolled: true,
              failed_attempts: 0,
              lockout_level: 0,
              locked_until: null,
            },
          ],
        });
      }
      if (url === "/api/v1/admin/mfa-reset-requests") {
        return mockJson({
          requests: [
            {
              request_id: "mr-1",
              target_user_id: "u-admin-2",
              target_email: "admin2@test.local",
              requested_by_id: "u-admin",
              approved_by_id: null,
              ticket_ref: "SEC-99",
              reason: "Lost phone",
              status: "pending",
              created_at: "2026-12-20T00:00:00Z",
              expires_at: "2026-12-21T00:00:00Z",
              decided_at: null,
            },
          ],
        });
      }
      if (url === "/api/v1/admin/kill-switch") {
        return mockJson({
          scope_key: "global",
          stopped: false,
          global_stopped: false,
          effective_stopped: false,
          reason: null,
          engaged_by: null,
          engaged_at: null,
          resumed_by: null,
          resumed_at: null,
          version: 1,
        });
      }
      if (url === "/api/v1/admin/users/u-admin" && init?.method === "PATCH") {
        return mockJson(
          { error_code: "LAST_ADMIN", message: "Cannot disable the last active Admin." },
          409,
        );
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <AdminUsersPage navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("SEC-99")).toBeInTheDocument();
      expect(screen.getByText(/2nd admin required/i)).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /^approve$/i })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: /disable admin@test\.local/i }));
    await user.click(screen.getByRole("button", { name: /^disable user$/i }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("LAST_ADMIN");
    });
  });

  it("displays LAB_OVERRIDE warning and entries on AdminLabTargetsPage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c-lt" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u-admin",
          email: "admin@test.local",
          platform_role: "admin",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: true,
        });
      }
      if (url === "/api/v1/projects") {
        return mockJson({
          projects: [
            {
              project_id: "p1",
              slug: "lab-proj",
              name: "Lab Project",
              description: null,
              status: "active",
              legal_hold: false,
              legal_hold_reason: null,
              target_scope_version: 1,
              scope_hash: "a".repeat(64),
              max_authz_days: 90,
              created_by: "u-admin",
              created_at: "2026-12-01T00:00:00Z",
            },
          ],
        });
      }
      if (url.startsWith("/api/v1/admin/lab-targets")) {
        return mockJson({
          lab_targets: [
            {
              target_id: "lt-1",
              project_id: "p1",
              label: "Isolated Target",
              cidr: "10.200.0.10/32",
              ports: [8080],
              justification: "Training",
              expires_at: "2027-01-01T00:00:00Z",
              status: "active",
              effective_status: "active",
              lab_override: true,
              created_by: "u-admin",
              created_at: "2026-12-01T00:00:00Z",
              revoked_at: null,
            },
          ],
        });
      }
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <AdminLabTargetsPage navigate={vi.fn()} />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("Isolated Target")).toBeInTheDocument();
      expect(screen.getAllByText("LAB_OVERRIDE").length).toBeGreaterThanOrEqual(1);
    });
  });
});
