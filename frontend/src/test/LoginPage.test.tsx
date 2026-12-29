import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { LoginPage } from "../pages/LoginPage";

describe("LoginPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders accessible login form with autocomplete and show-password toggle", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error_code: "UNAUTHENTICATED", message: "No session" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const navigate = vi.fn();
    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <LoginPage navigate={navigate} />
      </AuthProvider>,
    );

    const email = screen.getByLabelText(/email address/i);
    const password = screen.getByLabelText(/^password/i);
    expect(email).toHaveAttribute("autocomplete", "username");
    expect(password).toHaveAttribute("autocomplete", "current-password");
    expect(password).toHaveAttribute("type", "password");

    const toggle = screen.getByRole("button", { name: /show password/i });
    await userEvent.click(toggle);
    expect(password).toHaveAttribute("type", "text");
    expect(toggle).toHaveAttribute("aria-pressed", "true");
  });

  it("displays generic error banner when credentials fail and avoids token storage", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error_code: "UNAUTHENTICATED", message: "No session" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error_code: "INVALID_CREDENTIALS",
            message: "Invalid email or password.",
            request_id: "req-login-1",
            retryable: false,
          }),
          { status: 401, headers: { "Content-Type": "application/json" } },
        ),
      );
    const navigate = vi.fn();
    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <LoginPage navigate={navigate} />
      </AuthProvider>,
    );

    await userEvent.type(screen.getByLabelText(/email address/i), "alice@example.com");
    await userEvent.type(screen.getByLabelText(/^password/i), "wrong-password-123");
    await userEvent.click(screen.getByRole("button", { name: /^sign in$/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Invalid email or password.");
      expect(screen.getByRole("alert")).toHaveTextContent("INVALID_CREDENTIALS");
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});
