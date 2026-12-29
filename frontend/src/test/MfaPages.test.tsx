import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../state/auth";
import { MfaEnrollPage } from "../pages/MfaEnrollPage";
import { MfaVerifyPage } from "../pages/MfaVerifyPage";

describe("MFA pages", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders enrollment QR SVG and shows recovery codes once after confirmation", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") {
        return new Response(
          JSON.stringify({ state: "enrollment_only", csrf_token: "csrf-e1" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "/api/v1/auth/mfa/enroll/begin") {
        return new Response(
          JSON.stringify({
            secret: "JBSWY3DPEHPK3PXP",
            otpauth_uri:
              "otpauth://totp/BreachLab:a@b.local?secret=JBSWY3DPEHPK3PXP&issuer=BreachLab",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "/api/v1/auth/mfa/enroll/confirm") {
        return new Response(
          JSON.stringify({
            state: "active",
            csrf_token: "csrf-e2",
            recovery_codes: ["ABCD-EFGH-1234-5678", "IJKL-MNOP-1234-5678"],
            remaining_recovery_codes: 2,
            mfa_reset_banner: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({}), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <MfaEnrollPage />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
      expect(screen.getByRole("img", { name: /totp setup qr code/i })).toBeInTheDocument();
    });

    await userEvent.type(screen.getByLabelText(/confirm 6-digit authenticator code/i), "123456");
    await userEvent.click(screen.getByRole("button", { name: /enable mfa/i }));

    await waitFor(() => {
      expect(screen.getByText("Save your recovery codes")).toBeInTheDocument();
      expect(screen.getByText("ABCD-EFGH-1234-5678")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /continue to breachlab/i })).toBeDisabled();
  });

  it("switches MFA verify cleanly between TOTP and single-use recovery code", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({ state: "mfa_pending", csrf_token: "csrf-v1" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    render(
      <AuthProvider onForceRedirect={vi.fn()}>
        <MfaVerifyPage />
      </AuthProvider>,
    );

    expect(screen.getByLabelText(/6-digit authenticator code/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /use a recovery code/i }));
    expect(screen.getByLabelText(/recovery code/i)).toBeInTheDocument();
  });
});
