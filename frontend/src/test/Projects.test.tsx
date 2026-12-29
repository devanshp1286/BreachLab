import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { ProjectsPage } from "../pages/ProjectsPage";
import { ProjectOverviewPage } from "../pages/ProjectOverviewPage";

function mockJson(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Role-based project views", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows Create project button for Admin and hides it for Viewer", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c1" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u1",
          email: "admin@test.local",
          platform_role: "admin",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: true,
        });
      }
      if (url === "/api/v1/projects") return mockJson({ projects: [] });
      return mockJson({}, 404);
    });

    const { unmount } = render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <ProjectsPage navigate={vi.fn()} />
      </AuthProvider>,
    );
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /create project/i })).toBeInTheDocument();
    });
    unmount();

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
      if (url === "/api/v1/projects") return mockJson({ projects: [] });
      return mockJson({}, 404);
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <ProjectsPage navigate={vi.fn()} />
      </AuthProvider>,
    );
    await waitFor(() => {
      expect(screen.getByText(/not assigned to any active projects/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /create project/i })).toBeNull();
  });

  it("renders safe 404 message when project is missing or cross-project", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return mockJson({ state: "active", csrf_token: "c3" });
      if (url === "/api/v1/me") {
        return mockJson({
          user_id: "u3",
          email: "tester@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 10,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      return mockJson(
        { error_code: "NOT_FOUND", message: "Project not found.", request_id: "req-404" },
        404,
      );
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <ProjectOverviewPage projectId="00000000-0000-0000-0000-000000000001" navigate={vi.fn()} />
      </AuthProvider>,
    );
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: /project not found/i })).toBeInTheDocument();
      expect(screen.getByRole("alert")).toHaveTextContent("NOT_FOUND");
    });
  });
});
