import { useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import type { LoginResponse } from "../lib/types";
import { useAuth } from "../state/auth";
import { ErrorBanner } from "../components/ErrorBanner";
import { PasswordInput } from "../components/PasswordInput";

export function LoginPage({ navigate }: { navigate: (to: string, opts?: { replace?: boolean }) => void }) {
  const { completeLogin, authNotice, clearAuthNotice } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    clearAuthNotice();
    setSubmitting(true);
    try {
      const resp = await apiRequest<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: { email: email.trim(), password },
        skipAuthRedirect: true,
        skipStepUpPrompt: true,
      });
      setPassword("");
      await completeLogin(resp);
      if (resp.state === "enrollment_only") {
        navigate("/mfa/enroll", { replace: true });
      } else if (resp.state === "mfa_pending") {
        navigate("/mfa/verify", { replace: true });
      } else {
        navigate("/projects", { replace: true });
      }
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen flex items-center justify-center p-4 bg-[#0b1016]">
      <div className="w-full max-w-md bl-card flex flex-col gap-5">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2 text-sky-400 font-bold text-lg">
            <svg aria-hidden="true" viewBox="0 0 24 24" width={22} height={22}>
              <path
                fill="currentColor"
                d="M12 2 4 5.5v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V5.5L12 2Zm0 3.2 5 2.2v4.3c0 3.4-2.1 6.7-5 7.7-2.9-1-5-4.3-5-7.7V7.4l5-2.2Z"
              />
            </svg>
            <span className="text-[#e6edf6]">BreachLab</span>
          </div>
          <h1 className="text-xl font-semibold text-[#e6edf6] mt-2">Sign in</h1>
          <p className="text-sm text-[#93a4bc]">
            Multi-factor authentication is required for all accounts.
          </p>
        </div>

        {authNotice ? (
          <div
            role="status"
            className="rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-3 text-sm text-amber-100"
          >
            {authNotice}
          </div>
        ) : null}

        <ErrorBanner error={error} title="Sign-in failed" />

        <form onSubmit={handleSubmit} className="flex flex-col gap-4" method="post">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="login-email" className="text-sm font-medium text-[#e6edf6]">
              Email address
              <span className="ms-1 text-red-300" aria-hidden="true">
                *
              </span>
            </label>
            <input
              id="login-email"
              name="email"
              type="email"
              className="bl-input"
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              required
              autoFocus
              enterKeyHint="next"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <PasswordInput
            id="login-password"
            name="password"
            label="Password"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
          />

          <button type="submit" className="bl-btn bl-btn-primary w-full mt-1" disabled={submitting}>
            {submitting ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </div>
    </main>
  );
}
