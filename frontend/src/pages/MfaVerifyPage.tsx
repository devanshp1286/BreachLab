import { useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import type { MfaVerifyResponse } from "../lib/types";
import { useAuth } from "../state/auth";
import { ErrorBanner } from "../components/ErrorBanner";

export function MfaVerifyPage() {
  const { completeMfaVerify, logout } = useAuth();
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const resp = await apiRequest<MfaVerifyResponse>("/api/v1/auth/mfa/verify", {
        method: "POST",
        body: { code: code.trim(), use_recovery_code: useRecovery },
        skipStepUpPrompt: true,
      });
      setCode("");
      await completeMfaVerify(resp);
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  const toggleMode = () => {
    setUseRecovery((prev) => !prev);
    setCode("");
    setError(null);
  };

  return (
    <main className="min-h-screen flex items-center justify-center p-4 bg-[#0b1016]">
      <div className="w-full max-w-md bl-card flex flex-col gap-5">
        <div>
          <h1 className="text-xl font-semibold text-[#e6edf6]">Verify MFA</h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            {useRecovery
              ? "Enter one of your single-use recovery codes to complete sign-in."
              : "Enter the 6-digit code from your authenticator app."}
          </p>
        </div>

        <ErrorBanner error={error} title="Verification failed" />

        <form onSubmit={handleSubmit} className="flex flex-col gap-4" method="post">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="mfa-code" className="text-sm font-medium text-[#e6edf6]">
              {useRecovery ? "Recovery code" : "6-digit authenticator code"}
            </label>
            <input
              id="mfa-code"
              name="code"
              type="text"
              inputMode={useRecovery ? "text" : "numeric"}
              autoComplete="one-time-code"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              pattern={useRecovery ? undefined : "[0-9]{6}"}
              maxLength={useRecovery ? 64 : 6}
              required
              autoFocus
              enterKeyHint="done"
              className="bl-input bl-mono tracking-widest"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(useRecovery ? /\s+/g : /\s+/g, ""))}
            />
          </div>

          <button type="submit" className="bl-btn bl-btn-primary w-full" disabled={submitting}>
            {submitting ? "Verifying..." : "Verify & Sign in"}
          </button>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#263244]">
          <button
            type="button"
            className="text-sm text-sky-300 hover:text-sky-200 underline underline-offset-2"
            onClick={toggleMode}
          >
            {useRecovery ? "Use authenticator code instead" : "Use a recovery code"}
          </button>
          <button
            type="button"
            className="text-sm text-[#93a4bc] hover:text-[#e6edf6] underline underline-offset-2"
            onClick={() => void logout()}
          >
            Sign out
          </button>
        </div>
      </div>
    </main>
  );
}
