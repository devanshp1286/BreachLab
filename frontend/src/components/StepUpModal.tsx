import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import type { StepUpResponse } from "../lib/types";
import { ErrorBanner } from "./ErrorBanner";

/**
 * Global native modal <dialog> for MFA step-up verification (<= 10 min freshness).
 * Uses showModal() so browser provides inert background, focus containment, Esc, and focus return.
 */
export function StepUpModal({
  open,
  onSuccess,
  onCancel,
}: {
  open: boolean;
  onSuccess: (freshCsrfToken: string) => void;
  onCancel: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [code, setCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      setCode("");
      setError(null);
      setSubmitting(false);
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [open]);

  const handleClose = () => {
    const dialog = dialogRef.current;
    if (dialog) {
      dialog.returnValue = "";
    }
    if (open) {
      onCancel();
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const resp = await apiRequest<StepUpResponse>("/api/v1/auth/step-up", {
        method: "POST",
        body: { code: code.trim() },
        skipStepUpPrompt: true,
      });
      setCode("");
      onSuccess(resp.csrf_token);
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="step-up-dialog-title"
      onClose={handleClose}
    >
      <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-4">
        <div>
          <h1 id="step-up-dialog-title" className="text-lg font-semibold text-[#e6edf6]">
            Confirm Your Identity
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            This action requires a fresh MFA verification code (valid for 10 minutes).
          </p>
        </div>

        <ErrorBanner error={error} title="Verification failed" />

        <div className="flex flex-col gap-1.5">
          <label htmlFor="step-up-code" className="text-sm font-medium text-[#e6edf6]">
            6-digit authenticator code
          </label>
          <input
            id="step-up-code"
            name="code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            pattern="[0-9]{6}"
            maxLength={6}
            required
            autoFocus
            className="bl-input bl-mono tracking-widest"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\s+/g, ""))}
            enterKeyHint="done"
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            className="bl-btn bl-btn-secondary"
            onClick={() => dialogRef.current?.close()}
            disabled={submitting}
          >
            Cancel
          </button>
          <button type="submit" className="bl-btn bl-btn-primary" disabled={submitting}>
            {submitting ? "Verifying..." : "Verify & Continue"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
