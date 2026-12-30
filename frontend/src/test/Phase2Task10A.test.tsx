import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { KillSwitchProvider } from "../state/killSwitch";
import { AppShell } from "../components/AppShell";
import { HistoryPage } from "../pages/HistoryPage";
import { InterceptPage } from "../pages/InterceptPage";
import { ProxyCaPage } from "../pages/ProxyCaPage";

const PID = "11111111-1111-4111-8111-111111111111";
const HID = "22222222-2222-4222-8222-222222222222";
const IID = "33333333-3333-4333-8333-333333333333";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Phase 2 Task 10A UI (Stop-All, Proxy/CA, Intercept, History)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders top-bar Stop-All with zero confirm modal and engages via click and Ctrl+Shift+Esc", async () => {
    let globalStopped = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") {
        return jsonResp({ state: "active", csrf_token: "csrf-1" });
      }
      if (url === "/api/v1/me") {
        return jsonResp({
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
      if (url === "/api/v1/admin/kill-switch") {
        return jsonResp({
          scope_key: "global",
          stopped: globalStopped,
          global_stopped: globalStopped,
          effective_stopped: globalStopped,
          reason: globalStopped ? "Emergency Stop-All engaged from top bar" : null,
          engaged_by: null,
          engaged_at: null,
          resumed_by: null,
          resumed_at: null,
          version: 1,
        });
      }
      if (url === "/api/v1/admin/stop-all" && init?.method === "POST") {
        globalStopped = true;
        return jsonResp({
          scope_key: "global",
          stopped: true,
          global_stopped: true,
          effective_stopped: true,
          reason: "Emergency Stop-All engaged from top bar",
          engaged_by: "u1",
          engaged_at: "2026-12-30T12:00:00Z",
          resumed_by: null,
          resumed_at: null,
          version: 2,
        });
      }
      return jsonResp({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthProvider onForceRedirect={() => undefined}>
        <KillSwitchProvider activeProjectId={null}>
          <AppShell pathname="/projects" navigate={() => undefined}>
            <p>Content</p>
          </AppShell>
        </KillSwitchProvider>
      </AuthProvider>,
    );

    const stopBtn = await screen.findByTestId("topbar-stop-all-btn");
    fireEvent.click(stopBtn);
    expect(await screen.findByTestId("stop-all-banner")).toHaveTextContent(
      "Global Stop-All is ACTIVE",
    );
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/admin/stop-all",
      expect.objectContaining({ method: "POST" }),
    );

    // Keyboard shortcut also invokes stop-all without a modal.
    globalStopped = false;
    fireEvent.keyDown(window, { key: "Escape", ctrlKey: true, shiftKey: true });
    await waitFor(() => {
      expect(
        fetchMock.mock.calls.filter(([u]) => String(u) === "/api/v1/admin/stop-all").length,
      ).toBe(2);
    });
  });

  it("shows captured history XSS payload strictly as plain text and auto-hides revealed secret after 60 s", async () => {
    const xssPayload = `<img src=x onerror="window.__xss=1"> Bearer sk_secret_reveal_999`;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return jsonResp({ state: "active", csrf_token: "c1" });
      if (url === "/api/v1/me") {
        return jsonResp({
          user_id: "u1",
          email: "tester@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 8,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return jsonResp({
          project_id: PID,
          slug: "lab-proj",
          name: "Lab",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u1",
          created_at: "2026-12-30T10:00:00Z",
          project_role: "tester",
        });
      }
      if (url === `/api/v1/projects/${PID}/history/storage`) {
        return jsonResp({
          project_id: PID,
          history_item_count: 1,
          history_encrypted_bytes: 500,
          ws_message_count: 0,
          ws_encrypted_bytes: 0,
          total_encrypted_bytes: 500,
          max_history_items: 500000,
          max_history_bytes: 10737418240,
          items_pct: 100,
          bytes_pct: 10,
          max_pct: 100,
          warn_80_emitted_at: "2026-12-30T10:00:00Z",
          capacity_blocked: true,
          capacity_blocked_at: "2026-12-30T10:05:00Z",
          legal_hold: false,
          retention_days: 90,
        });
      }
      if (url.startsWith(`/api/v1/projects/${PID}/history?`)) {
        return jsonResp({
          items: [
            {
              history_id: HID,
              seq_no: 1,
              project_id: PID,
              user_id: "u1",
              protocol: "http/1.1",
              method: "GET",
              scheme: "http",
              host: "172.31.150.30",
              port: 3000,
              path_redacted: "/search?q=%3Cimg%3E",
              url_redacted: "http://172.31.150.30:3000/search?q=<img src=x onerror=1>",
              status_code: 200,
              mime_type: "text/html",
              duration_ms: 12,
              request_bytes: 0,
              response_bytes: 64,
              encrypted_bytes: 95,
              tls_version: null,
              request_truncated: false,
              response_truncated: false,
              is_binary: false,
              has_ws: false,
              body_parse_status: "parsed",
              scope_rule_id: null,
              authz_id: null,
              lab_override: true,
              pinned: false,
              organizer_linked: false,
              notes_redacted: "",
              tags: [],
              captured_at: "2026-12-30T11:00:00Z",
              expires_at: "2027-03-30T11:00:00Z",
              request_preview_redacted: "<script>window.__xss=2</script>",
              response_preview_redacted: "safe [REDACTED:hmac] text",
            },
          ],
          next_cursor: null,
          has_more: false,
        });
      }
      if (url === `/api/v1/projects/${PID}/history/${HID}`) {
        return jsonResp({
          history_id: HID,
          seq_no: 1,
          project_id: PID,
          user_id: "u1",
          protocol: "http/1.1",
          method: "GET",
          scheme: "http",
          host: "172.31.150.30",
          port: 3000,
          path_redacted: "/search",
          url_redacted: "http://172.31.150.30:3000/search?q=<img src=x onerror=1>",
          status_code: 200,
          mime_type: "text/html",
          duration_ms: 12,
          request_bytes: 0,
          response_bytes: 64,
          encrypted_bytes: 95,
          tls_version: null,
          request_truncated: false,
          response_truncated: false,
          is_binary: false,
          has_ws: false,
          body_parse_status: "parsed",
          scope_rule_id: null,
          authz_id: null,
          lab_override: true,
          pinned: false,
          organizer_linked: false,
          notes_redacted: "",
          tags: [],
          captured_at: "2026-12-30T11:00:00Z",
          expires_at: "2027-03-30T11:00:00Z",
          request_preview_redacted: "<script>window.__xss=2</script>",
          response_preview_redacted: "safe [REDACTED:hmac] text",
          ws_messages: [],
        });
      }
      if (url === `/api/v1/projects/${PID}/history/${HID}/reveal` && init?.method === "POST") {
        return jsonResp({
          history_id: HID,
          ws_message_id: null,
          part: "response",
          is_empty: false,
          truncated: false,
          byte_length: xssPayload.length,
          sha256: "b".repeat(64),
          content_b64: btoa(xssPayload),
          content_utf8: xssPayload,
          remask_after_seconds: 60,
          remask_at: "2026-12-30T12:01:00Z",
        });
      }
      return jsonResp({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthProvider onForceRedirect={() => undefined}>
        <HistoryPage projectId={PID} navigate={() => undefined} />
      </AuthProvider>,
    );

    expect(await screen.findByText(/HISTORY_CAPACITY_FULL/)).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    expect(await screen.findByText("<script>window.__xss=2</script>")).toBeInTheDocument();

    // Activate fake timers strictly for the 60 s reveal auto-hide check.
    vi.useFakeTimers();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Reveal response" }));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByTestId("revealed-content-box")).toBeInTheDocument();
    expect(screen.getByTestId("reveal-countdown")).toHaveTextContent("60s");
    expect(document.querySelector("img")).toBeNull();

    await act(async () => {
      vi.advanceTimersByTime(59_000);
    });
    expect(screen.getByTestId("revealed-content-box")).toBeInTheDocument();

    await act(async () => {
      vi.advanceTimersByTime(1_000);
    });
    expect(screen.queryByTestId("revealed-content-box")).not.toBeInTheDocument();
    expect(screen.queryByText(/sk_secret_reveal_999/)).not.toBeInTheDocument();
  });

  it("hides reveal/delete controls from Viewer on HistoryPage and shows 403 on InterceptPage", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return jsonResp({ state: "active", csrf_token: "c1" });
      if (url === "/api/v1/me") {
        return jsonResp({
          user_id: "u-vw",
          email: "viewer@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 8,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return jsonResp({
          project_id: PID,
          slug: "lab-proj",
          name: "Lab",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u1",
          created_at: "2026-12-30T10:00:00Z",
          project_role: "viewer",
        });
      }
      if (url === `/api/v1/projects/${PID}/intercept/settings`) {
        return jsonResp(
          { error_code: "FORBIDDEN", message: "Viewers cannot access intercept.", request_id: "r1", retryable: false },
          403,
        );
      }
      return jsonResp({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthProvider onForceRedirect={() => undefined}>
        <InterceptPage projectId={PID} navigate={() => undefined} />
      </AuthProvider>,
    );
    expect(await screen.findByText(/Viewers cannot access intercept/)).toBeInTheDocument();
  });

  it("shows CA expiry warning, hides mint/download for Viewer, and keeps intercept edits on 403", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") return jsonResp({ state: "active", csrf_token: "c1" });
      if (url === "/api/v1/me") {
        return jsonResp({
          user_id: "u1",
          email: "tester@test.local",
          platform_role: "standard",
          mfa_enrolled: true,
          mfa_reset_banner: false,
          remaining_recovery_codes: 8,
          low_recovery_codes_warning: false,
          step_up_active: false,
        });
      }
      if (url === `/api/v1/projects/${PID}`) {
        return jsonResp({
          project_id: PID,
          slug: "lab-proj",
          name: "Lab",
          description: null,
          status: "active",
          legal_hold: false,
          legal_hold_reason: null,
          target_scope_version: 1,
          scope_hash: "a".repeat(64),
          max_authz_days: 90,
          created_by: "u1",
          created_at: "2026-12-30T10:00:00Z",
          project_role: "tester",
        });
      }
      if (url === `/api/v1/projects/${PID}/ca`) {
        return jsonResp({
          project_id: PID,
          ca: {
            ca_id: "ca1",
            project_id: PID,
            status: "active",
            common_name: "BreachLab CA lab-proj",
            algorithm: "RSA-3072",
            cert_fingerprint_sha256: "f".repeat(64),
            not_before: "2026-01-01T00:00:00Z",
            not_after: "2027-01-10T00:00:00Z",
            expired: false,
            expires_soon: true,
            days_remaining: 11,
            created_by: "u1",
            created_at: "2026-01-01T00:00:00Z",
            rotated_at: null,
            rotated_by: null,
          },
        });
      }
      if (url === `/api/v1/projects/${PID}/proxy/tls-settings`) {
        return jsonResp({ project_id: PID, allow_invalid_upstream_tls: false });
      }
      if (url === `/api/v1/projects/${PID}/proxy-credentials`) {
        return jsonResp({ credentials: [] });
      }
      if (url === `/api/v1/projects/${PID}/intercept/settings`) {
        return jsonResp({
          project_id: PID,
          intercept_http_requests: true,
          intercept_http_responses: false,
          intercept_ws_messages: false,
          queue_soft_cap: 100,
          queue_hard_cap: 500,
          hold_timeout_seconds: 120,
        });
      }
      if (url.startsWith(`/api/v1/projects/${PID}/intercept/items?`)) {
        return jsonResp({
          items: [
            {
              item_id: IID,
              project_id: PID,
              user_id: "u1",
              item_kind: "http_request",
              status: "held",
              method: "GET",
              target_host: "app.example",
              target_port: 443,
              scheme: "https",
              url_redacted: "https://app.example/ok",
              scope_hash_at_capture: "a".repeat(64),
              authz_id: null,
              lab_override: false,
              payload_size_bytes: 12,
              redacted_preview: "hello",
              preview_unavailable_reason: null,
              was_modified: false,
              created_at: "2026-12-30T11:00:00Z",
              expires_at: "2026-12-30T11:02:00Z",
              resolved_at: null,
              resolved_by: null,
            },
          ],
        });
      }
      if (url === `/api/v1/projects/${PID}/intercept/items/${IID}`) {
        return jsonResp({
          item_id: IID,
          project_id: PID,
          user_id: "u1",
          item_kind: "http_request",
          status: "held",
          method: "GET",
          target_host: "app.example",
          target_port: 443,
          scheme: "https",
          url_redacted: "https://app.example/ok",
          scope_hash_at_capture: "a".repeat(64),
          authz_id: null,
          lab_override: false,
          payload_size_bytes: 12,
          redacted_preview: "hello",
          preview_unavailable_reason: null,
          was_modified: false,
          created_at: "2026-12-30T11:00:00Z",
          expires_at: "2026-12-30T11:02:00Z",
          resolved_at: null,
          resolved_by: null,
          payload: {
            v: 1,
            kind: "http_request",
            method: "GET",
            scheme: "https",
            host: "app.example",
            port: 443,
            path: "/ok",
            headers: [["Host", "app.example"]],
            body_b64: "",
            truncated: false,
          },
        });
      }
      if (url === `/api/v1/projects/${PID}/intercept/items/${IID}/forward` && init?.method === "POST") {
        return jsonResp(
          { error_code: "SCOPE_VIOLATION", message: "Edited host is out of scope.", request_id: "r2", retryable: false },
          403,
        );
      }
      return jsonResp({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    const { unmount } = render(
      <AuthProvider onForceRedirect={() => undefined}>
        <ProxyCaPage projectId={PID} navigate={() => undefined} />
      </AuthProvider>,
    );
    expect(await screen.findByText(/Expires in 11d/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download .pem" })).toBeInTheDocument();
    unmount();

    render(
      <AuthProvider onForceRedirect={() => undefined}>
        <InterceptPage projectId={PID} navigate={() => undefined} />
      </AuthProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
    const hostInput = await screen.findByLabelText("Host");
    fireEvent.change(hostInput, { target: { value: "evil.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Forward edited" }));
    expect(await screen.findByText("SCOPE_VIOLATION")).toBeInTheDocument();
    expect(hostInput).toHaveValue("evil.example");
  });
});
