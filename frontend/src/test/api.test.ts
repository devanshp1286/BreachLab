import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiRequest, getCsrfToken, registerApiHandlers, setCsrfToken } from "../lib/api";

describe("apiRequest security and error handling", () => {
  afterEach(() => {
    setCsrfToken(null);
    registerApiHandlers({ onUnauthenticated: null, onStepUpRequired: null });
    vi.restoreAllMocks();
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it("keeps CSRF token in memory only and sends X-CSRF-Token on mutations", async () => {
    setCsrfToken("csrf-mem-123");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const res = await apiRequest<{ ok: boolean }>("/api/v1/projects", {
      method: "POST",
      body: { name: "Test" },
    });
    expect(res.ok).toBe(true);
    expect(getCsrfToken()).toBe("csrf-mem-123");
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.credentials).toBe("same-origin");
    expect(init.cache).toBe("no-store");
    expect((init.headers as Record<string, string>)["X-CSRF-Token"]).toBe("csrf-mem-123");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("triggers unauthenticated handler on 401 SESSION_EXPIRED", async () => {
    const onUnauth = vi.fn();
    registerApiHandlers({ onUnauthenticated: onUnauth, onStepUpRequired: null });

    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          error_code: "SESSION_EXPIRED",
          message: "Session has expired due to inactivity.",
          request_id: "req-1",
          retryable: false,
        }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      ),
    );

    await expect(apiRequest("/api/v1/me")).rejects.toBeInstanceOf(ApiError);
    expect(onUnauth).toHaveBeenCalledWith(
      "SESSION_EXPIRED",
      "Session has expired due to inactivity.",
    );
  });

  it("does not trigger unauthenticated handler on 401 INVALID_CREDENTIALS (wrong MFA/step-up/password)", async () => {
    const onUnauth = vi.fn();
    registerApiHandlers({ onUnauthenticated: onUnauth, onStepUpRequired: null });

    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          error_code: "INVALID_CREDENTIALS",
          message: "Verification code is invalid.",
          request_id: "req-mfa",
          retryable: false,
        }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      ),
    );

    await expect(
      apiRequest("/api/v1/auth/mfa/verify", {
        method: "POST",
        body: { code: "000000", use_recovery_code: false },
      }),
    ).rejects.toBeInstanceOf(ApiError);
    expect(onUnauth).not.toHaveBeenCalled();
  });

  it("prompts step-up modal and retries once when server returns STEP_UP_REQUIRED", async () => {
    const onStepUp = vi.fn().mockImplementation(async () => {
      setCsrfToken("rotated-csrf");
      return true;
    });
    registerApiHandlers({ onUnauthenticated: null, onStepUpRequired: onStepUp });

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error_code: "STEP_UP_REQUIRED",
            message: "Fresh MFA required.",
            retryable: false,
          }),
          { status: 403, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ archived: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );

    const out = await apiRequest<{ archived: boolean }>("/api/v1/projects/p1/archive", {
      method: "POST",
    });
    expect(out.archived).toBe(true);
    expect(onStepUp).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondHeaders = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(secondHeaders["X-CSRF-Token"]).toBe("rotated-csrf");
  });
});
