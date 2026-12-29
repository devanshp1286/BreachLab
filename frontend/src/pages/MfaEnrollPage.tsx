import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import type { MfaEnrollBeginResponse, MfaEnrollConfirmResponse } from "../lib/types";
import { useAuth } from "../state/auth";
import { ErrorBanner } from "../components/ErrorBanner";
import { QrCodeSvg } from "../components/QrCodeSvg";

export function MfaEnrollPage() {
  const { pendingRecoveryCodes, completeMfaEnroll, acknowledgeRecoveryCodes, logout } = useAuth();
  const [setup, setSetup] = useState<MfaEnrollBeginResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [code, setCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [savedConfirmed, setSavedConfirmed] = useState(false);

  useEffect(() => {
    if (pendingRecoveryCodes) {
      setLoading(false);
      return;
    }
    let mounted = true;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await apiRequest<MfaEnrollBeginResponse>("/api/v1/auth/mfa/enroll/begin", {
          method: "POST",
          skipStepUpPrompt: true,
        });
        if (mounted) {
          setSetup(res);
        }
      } catch (err) {
        if (mounted) {
          setError(err);
        }
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    })();
    return () => {
      mounted = false;
    };
  }, [pendingRecoveryCodes]);

  const handleConfirm = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const resp = await apiRequest<MfaEnrollConfirmResponse>("/api/v1/auth/mfa/enroll/confirm", {
        method: "POST",
        body: { code: code.trim() },
        skipStepUpPrompt: true,
      });
      setCode("");
      completeMfaEnroll(resp);
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  const copyText = async (value: string, setter: (ok: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(value);
      setter(true);
      setTimeout(() => setter(false), 2000);
    } catch {
      setter(false);
    }
  };

  if (pendingRecoveryCodes) {
    return (
      <main className="min-h-screen flex items-center justify-center p-4 bg-[#0b1016]">
        <div className="w-full max-w-lg bl-card flex flex-col gap-5">
          <div>
            <h1 className="text-xl font-semibold text-[#e6edf6]">Save your recovery codes</h1>
            <p className="mt-1 text-sm text-[#93a4bc]">
              Each code can be used once if you lose access to your authenticator app. These codes
              will not be shown again.
            </p>
          </div>

          <ul
            aria-label="Single-use recovery codes"
            className="grid grid-cols-2 gap-2 rounded-lg border border-[#394a63] bg-[#0b1016] p-4 list-none m-0"
          >
            {pendingRecoveryCodes.map((rc) => (
              <li key={rc} className="bl-mono text-sm text-emerald-200 select-all">
                {rc}
              </li>
            ))}
          </ul>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              onClick={() => void copyText(pendingRecoveryCodes.join("\n"), setCopiedCodes)}
            >
              {copiedCodes ? "Copied" : "Copy codes"}
            </button>
          </div>

          <div className="flex items-start gap-2.5 pt-2 border-t border-[#263244]">
            <input
              id="saved-codes-check"
              type="checkbox"
              className="mt-1 h-4 w-4 accent-sky-400"
              checked={savedConfirmed}
              onChange={(e) => setSavedConfirmed(e.target.checked)}
            />
            <label htmlFor="saved-codes-check" className="text-sm text-[#e6edf6]">
              I have stored these recovery codes in a safe place.
            </label>
          </div>

          <button
            type="button"
            className="bl-btn bl-btn-primary w-full"
            disabled={!savedConfirmed}
            onClick={() => void acknowledgeRecoveryCodes()}
          >
            Continue to BreachLab
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen flex items-center justify-center p-4 bg-[#0b1016]">
      <div className="w-full max-w-lg bl-card flex flex-col gap-5">
        <div>
          <h1 className="text-xl font-semibold text-[#e6edf6]">Set up mandatory MFA</h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            Scan this locally generated QR code with an authenticator app (no external QR service is
            contacted), or enter the setup key manually.
          </p>
        </div>

        <ErrorBanner error={error} title="MFA enrollment error" />

        {loading ? (
          <p className="text-sm text-[#93a4bc]" role="status">
            Generating TOTP enrollment key...
          </p>
        ) : setup ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-col sm:flex-row items-center gap-5 rounded-lg border border-[#263244] bg-[#0b1016] p-4">
              <QrCodeSvg value={setup.otpauth_uri} label="TOTP setup QR code for BreachLab" />
              <div className="flex flex-col gap-2 min-w-0 flex-1">
                <span className="text-xs font-semibold uppercase tracking-wide text-[#93a4bc]">
                  Manual setup key
                </span>
                <code className="bl-mono text-sm break-all text-sky-200 select-all">
                  {setup.secret}
                </code>
                <button
                  type="button"
                  className="bl-btn bl-btn-secondary self-start mt-1"
                  onClick={() => void copyText(setup.secret, setCopiedSecret)}
                >
                  {copiedSecret ? "Copied" : "Copy key"}
                </button>
              </div>
            </div>

            <form onSubmit={handleConfirm} className="flex flex-col gap-4" method="post">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="enroll-code" className="text-sm font-medium text-[#e6edf6]">
                  Confirm 6-digit authenticator code
                </label>
                <input
                  id="enroll-code"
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
                  enterKeyHint="done"
                  className="bl-input bl-mono tracking-widest"
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\s+/g, ""))}
                />
              </div>

              <button type="submit" className="bl-btn bl-btn-primary w-full" disabled={submitting}>
                {submitting ? "Confirming..." : "Enable MFA"}
              </button>
            </form>
          </div>
        ) : null}

        <div className="flex justify-end pt-2 border-t border-[#263244]">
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
