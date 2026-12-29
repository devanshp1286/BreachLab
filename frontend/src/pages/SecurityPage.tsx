import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest, setCsrfToken } from "../lib/api";
import type { UserSessionItem } from "../lib/types";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { PasswordInput } from "../components/PasswordInput";
import { StatusBadge } from "../components/StatusBadge";

function formatUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function SecurityPage() {
  const { me, refreshMe, forceSignOutLocal } = useAuth();
  const [sessions, setSessions] = useState<UserSessionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState<unknown>(null);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState<unknown>(null);
  const [pwNotice, setPwNotice] = useState<string | null>(null);

  const [regenBusy, setRegenBusy] = useState(false);
  const [regenError, setRegenError] = useState<unknown>(null);
  const [newCodes, setNewCodes] = useState<string[] | null>(null);

  const [revokeAllOpen, setRevokeAllOpen] = useState(false);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<unknown>(null);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setSessionsError(null);
    try {
      const res = await apiRequest<{ sessions: UserSessionItem[] }>("/api/v1/me/sessions");
      setSessions(res.sessions);
    } catch (err) {
      setSessionsError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setPwError(null);
    setPwNotice(null);
    setPwBusy(true);
    try {
      const res = await apiRequest<{ changed: boolean; csrf_token: string }>(
        "/api/v1/auth/password/change",
        {
          method: "POST",
          body: { current_password: currentPassword, new_password: newPassword },
        },
      );
      setCsrfToken(res.csrf_token);
      setCurrentPassword("");
      setNewPassword("");
      setPwNotice("Password updated. All other sessions were revoked.");
      await loadSessions();
    } catch (err) {
      setPwError(err);
    } finally {
      setPwBusy(false);
    }
  };

  const handleRegenerateCodes = async () => {
    setRegenError(null);
    setNewCodes(null);
    setRegenBusy(true);
    try {
      const res = await apiRequest<{ recovery_codes: string[]; remaining_recovery_codes: number }>(
        "/api/v1/auth/recovery-codes/regenerate",
        { method: "POST" },
      );
      setNewCodes(res.recovery_codes);
      await refreshMe();
    } catch (err) {
      setRegenError(err);
    } finally {
      setRegenBusy(false);
    }
  };

  const handleRevokeSession = async (session: UserSessionItem) => {
    setSessionsError(null);
    try {
      await apiRequest(`/api/v1/me/sessions/${session.session_id}`, { method: "DELETE" });
      if (session.is_current) {
        forceSignOutLocal("You signed out of the current session.");
        return;
      }
      await loadSessions();
    } catch (err) {
      setSessionsError(err);
    }
  };

  const handleRevokeAll = async () => {
    setRevokeError(null);
    setRevokeBusy(true);
    try {
      await apiRequest("/api/v1/me/sessions/revoke-all", { method: "POST" });
      setRevokeAllOpen(false);
      forceSignOutLocal("All active sessions were signed out.");
    } catch (err) {
      setRevokeError(err);
    } finally {
      setRevokeBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
            Security &amp; Sessions
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            Manage your password, single-use recovery codes, and active browser sessions.
          </p>
        </div>
        {me ? (
          <div className="flex items-center gap-2">
            <StatusBadge
              tone={me.step_up_active ? "ok" : "neutral"}
              label={me.step_up_active ? "Step-up active" : "Step-up required for changes"}
            />
            <StatusBadge
              tone={me.low_recovery_codes_warning ? "warn" : "ok"}
              label={`${me.remaining_recovery_codes} recovery codes`}
            />
          </div>
        ) : null}
      </div>

      <section className="bl-card flex flex-col gap-4" aria-labelledby="sessions-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="sessions-heading" className="text-lg font-semibold text-[#e6edf6]">
              Active Sessions
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Maximum 5 concurrent sessions per account. Revoking a session closes its live sockets
              within 5 seconds.
            </p>
          </div>
          <button
            type="button"
            className="bl-btn bl-btn-danger"
            onClick={() => {
              setRevokeError(null);
              setRevokeAllOpen(true);
            }}
          >
            Sign out all sessions
          </button>
        </div>

        <ErrorBanner error={sessionsError} />

        {loading ? (
          <p className="text-sm text-[#93a4bc]" role="status">
            Loading active sessions...
          </p>
        ) : sessions.length === 0 ? (
          <p className="text-sm text-[#93a4bc]">No active sessions returned.</p>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="sessions-table-caption"
            className="table-wrapper"
          >
            <table className="bl-table">
              <caption id="sessions-table-caption">Active sessions for your account</caption>
              <thead>
                <tr>
                  <th scope="col">Session</th>
                  <th scope="col">IP Address</th>
                  <th scope="col">Last Active</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Step-up</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.session_id}>
                    <th scope="row">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="bl-mono text-xs">{s.session_id.slice(0, 8)}</span>
                        {s.is_current ? <StatusBadge tone="accent" label="Current" /> : null}
                      </div>
                    </th>
                    <td data-label="IP Address" className="bl-mono text-xs text-[#c7d4e6]">
                      {s.ip_address || "Unknown"}
                    </td>
                    <td data-label="Last Active" className="text-xs text-[#c7d4e6]">
                      {formatUtc(s.last_seen_at)}
                    </td>
                    <td data-label="Expires" className="text-xs text-[#c7d4e6]">
                      {formatUtc(s.expires_at)}
                    </td>
                    <td data-label="Step-up">
                      <StatusBadge
                        tone={s.step_up_active ? "ok" : "neutral"}
                        label={s.step_up_active ? "Fresh" : "Standard"}
                      />
                    </td>
                    <td data-label="Action">
                      <button
                        type="button"
                        className="bl-btn bl-btn-danger"
                        onClick={() => void handleRevokeSession(s)}
                      >
                        {s.is_current ? "Sign out" : "Revoke"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bl-card flex flex-col gap-4" aria-labelledby="password-heading">
          <div>
            <h2 id="password-heading" className="text-lg font-semibold text-[#e6edf6]">
              Change Password
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Requires MFA step-up. Changing your password revokes all other sessions and proxy
              credentials.
            </p>
          </div>

          {pwNotice ? (
            <div
              role="status"
              className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
            >
              {pwNotice}
            </div>
          ) : null}
          <ErrorBanner error={pwError} title="Password change failed" />

          <form onSubmit={handlePasswordChange} className="flex flex-col gap-4" method="post">
            <PasswordInput
              id="current-password"
              name="current_password"
              label="Current password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={setCurrentPassword}
            />
            <PasswordInput
              id="new-password"
              name="new_password"
              label="New password"
              autoComplete="new-password"
              minLength={12}
              hint="Minimum 12 characters, maximum 128 characters."
              value={newPassword}
              onChange={setNewPassword}
            />
            <button type="submit" className="bl-btn bl-btn-primary self-start" disabled={pwBusy}>
              {pwBusy ? "Updating..." : "Update password"}
            </button>
          </form>
        </section>

        <section className="bl-card flex flex-col gap-4" aria-labelledby="recovery-heading">
          <div>
            <h2 id="recovery-heading" className="text-lg font-semibold text-[#e6edf6]">
              Recovery Codes
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Regenerating issues 10 fresh single-use codes and immediately invalidates all prior
              codes. Requires MFA step-up.
            </p>
          </div>

          <ErrorBanner error={regenError} title="Recovery code regeneration failed" />

          {newCodes ? (
            <div className="flex flex-col gap-3">
              <div
                role="status"
                className="rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-2.5 text-sm text-amber-100"
              >
                Save these codes now. They will not be displayed again.
              </div>
              <ul
                aria-label="Newly generated recovery codes"
                className="grid grid-cols-2 gap-2 rounded-lg border border-[#394a63] bg-[#0b1016] p-4 list-none m-0"
              >
                {newCodes.map((rc) => (
                  <li key={rc} className="bl-mono text-sm text-emerald-200 select-all">
                    {rc}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                className="bl-btn bl-btn-secondary self-start"
                onClick={() => setNewCodes(null)}
              >
                Hide codes
              </button>
            </div>
          ) : null}

          <button
            type="button"
            className="bl-btn bl-btn-secondary self-start"
            disabled={regenBusy}
            onClick={() => void handleRegenerateCodes()}
          >
            {regenBusy ? "Regenerating..." : "Regenerate recovery codes"}
          </button>
        </section>
      </div>

      <ConfirmDialog
        open={revokeAllOpen}
        title="Sign out all sessions?"
        description="Every active session for your account (including this browser) and all linked proxy credentials will be revoked immediately."
        confirmLabel="Sign out all sessions"
        error={revokeError}
        busy={revokeBusy}
        onConfirm={handleRevokeAll}
        onClose={() => setRevokeAllOpen(false)}
      />
    </div>
  );
}
