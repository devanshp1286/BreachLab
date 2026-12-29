import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { StepUpModal } from "../components/StepUpModal";

describe("StepUpModal", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("submits TOTP code and returns fresh CSRF token", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({ csrf_token: "fresh-csrf-99", step_up_expires_in_seconds: 600 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const onSuccess = vi.fn();
    const onCancel = vi.fn();
    render(<StepUpModal open={true} onSuccess={onSuccess} onCancel={onCancel} />);

    expect(screen.getByText("Confirm Your Identity")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/6-digit authenticator code/i), "654321");
    await userEvent.click(screen.getByRole("button", { name: /verify & continue/i }));

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledWith("fresh-csrf-99");
    });
  });

  it("shows inline error on invalid step-up code", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error_code: "INVALID_CREDENTIALS",
          message: "Invalid verification code.",
          retryable: false,
        }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      ),
    );
    const onSuccess = vi.fn();
    render(<StepUpModal open={true} onSuccess={onSuccess} onCancel={vi.fn()} />);

    await userEvent.type(screen.getByLabelText(/6-digit authenticator code/i), "000000");
    await userEvent.click(screen.getByRole("button", { name: /verify & continue/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Invalid verification code.");
    });
    expect(onSuccess).not.toHaveBeenCalled();
  });
});
