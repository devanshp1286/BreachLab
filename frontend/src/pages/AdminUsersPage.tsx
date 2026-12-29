import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import { formatUtc } from "../lib/format";
import type {
  AdminUserSummary,
  GlobalKillSwitchState,
  MfaResetRequestItem,
  PlatformRole,
} from "../lib/types";
import { useAuth } from "../state/auth";
import { AdminTabs } from "../components/AdminTabs";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { PasswordInput } from "../components/PasswordInput";
import { StatusBadge } from "../components/StatusBadge";

function MfaResetDialog({
  user,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  user: AdminUserSummary | null;
  busy: boolean;
  error: unknown;
  onConfirm: (ticketRef: string, reason: string) => Promise<void>;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const ticketId = useId();
  const reasonId = useId();
  const [ticketRef, setTicketRef] = useState("");
  const [reason, setReason] = useState("");

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (user) {
      setTicketRef("");
      setReason("");
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [user]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ticketRef.trim() || !reason.trim() || busy) return;
    await onConfirm(ticketRef.trim(), reason.trim());
  };

  const isTargetAdmin = user?.platform_role === "admin";

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={() => {
        if (user) onClose();
      }}
    >
      <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-4">
        <div>
          <h1 id={titleId} className="text-lg font-semibold text-[#e6edf6]">
            Reset MFA for {user?.email}
          </h1>
          <p className="mt-2 rounded-lg border border-red-900 bg-[#2d1419] px-3 py-2 text-sm text-red-100">
            {isTargetAdmin
              ? "Dual-control required: target is an Admin. Submitting creates a 24-hour MFA reset request that a DIFFERENT Admin must approve with MFA step-up."
              : "Irreversible action: immediately clears TOTP secret and recovery codes, revokes all active sessions and proxy credentials within 5 seconds, and forces MFA re-enrollment on next login. Requires MFA step-up."}
          </p>
        </div>
        <ErrorBanner error={error} />
        <div className="flex flex-col gap-1.5">
          <label htmlFor={ticketId} className="text-sm font-medium text-[#e6edf6]">
            Ticket reference
          </label>
          <input
            id={ticketId}
            type="text"
            className="bl-input bl-mono"
            required
            maxLength={128}
            placeholder="SEC-1234"
            value={ticketRef}
            onChange={(e) => setTicketRef(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <label htmlFor={reasonId} className="text-sm font-medium text-[#e6edf6]">
            Reason (recorded in audit log)
          </label>
          <textarea
            id={reasonId}
            className="bl-textarea"
            rows={3}
            required
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            className="bl-btn bl-btn-secondary"
            autoFocus
            disabled={busy}
            onClick={() => ref.current?.close()}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="bl-btn bl-btn-danger"
            disabled={!ticketRef.trim() || !reason.trim() || busy}
          >
            {busy
              ? "Submitting..."
              : isTargetAdmin
                ? "Create reset request"
                : "Reset MFA immediately"}
          </button>
        </div>
      </form>
    </dialog>
  );
}

export function AdminUsersPage({ navigate }: { navigate: (to: string) => void }) {
  const { me } = useAuth();
  const [users, setUsers] = useState<AdminUserSummary[]>([]);
  const [requests, setRequests] = useState<MfaResetRequestItem[]>([]);
  const [killSwitch, setKillSwitch] = useState<GlobalKillSwitchState | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Kill switch
  const [resumeReason, setResumeReason] = useState("");
  const [ksBusy, setKsBusy] = useState(false);

  // Create user
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<PlatformRole>("standard");
  const [creating, setCreating] = useState(false);

  // Confirmations
  const [pendingPatch, setPendingPatch] = useState<{
    user: AdminUserSummary;
    platform_role?: PlatformRole;
    status?: "active" | "disabled" | "deactivated";
    title: string;
    description: string;
    confirmLabel: string;
  } | null>(null);
  const [revokeUser, setRevokeUser] = useState<AdminUserSummary | null>(null);
  const [mfaResetTarget, setMfaResetTarget] = useState<AdminUserSummary | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [dialogError, setDialogError] = useState<unknown>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [uRes, rRes, kRes] = await Promise.all([
        apiRequest<{ users: AdminUserSummary[] }>("/api/v1/admin/users"),
        apiRequest<{ requests: MfaResetRequestItem[] }>("/api/v1/admin/mfa-reset-requests"),
        apiRequest<GlobalKillSwitchState>("/api/v1/admin/kill-switch"),
      ]);
      setUsers(uRes.users);
      setRequests(rRes.requests);
      setKillSwitch(kRes);
    } catch (err) {
      setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleGlobalStopAll = async () => {
    setActionError(null);
    setNotice(null);
    setKsBusy(true);
    try {
      const res = await apiRequest<GlobalKillSwitchState>("/api/v1/admin/stop-all", {
        method: "POST",
        body: { reason: "Engaged from Admin Console" },
      });
      setKillSwitch(res);
      setNotice("Global Stop-All engaged across all projects.");
    } catch (err) {
      setActionError(err);
    } finally {
      setKsBusy(false);
    }
  };

  const handleGlobalResume = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setKsBusy(true);
    try {
      const res = await apiRequest<GlobalKillSwitchState>("/api/v1/admin/resume", {
        method: "POST",
        body: { reason: resumeReason.trim() },
      });
      setKillSwitch(res);
      setResumeReason("");
      setNotice("Global Stop-All resumed.");
    } catch (err) {
      setActionError(err);
    } finally {
      setKsBusy(false);
    }
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setCreating(true);
    try {
      const created = await apiRequest<AdminUserSummary>("/api/v1/admin/users", {
        method: "POST",
        body: { email: newEmail.trim(), password: newPassword, platform_role: newRole },
      });
      setNewEmail("");
      setNewPassword("");
      setNotice(`Created user ${created.email}. Mandatory MFA enrollment applies on first sign-in.`);
      await loadAll();
    } catch (err) {
      setActionError(err);
    } finally {
      setCreating(false);
    }
  };

  const handleConfirmPatch = async () => {
    if (!pendingPatch) return;
    setConfirmBusy(true);
    setDialogError(null);
    try {
      await apiRequest(`/api/v1/admin/users/${pendingPatch.user.user_id}`, {
        method: "PATCH",
        body: {
          platform_role: pendingPatch.platform_role,
          status: pendingPatch.status,
        },
      });
      setNotice(`Updated account ${pendingPatch.user.email}.`);
      setPendingPatch(null);
      await loadAll();
    } catch (err) {
      setDialogError(err);
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleUnlockUser = async (user: AdminUserSummary) => {
    setActionError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/v1/admin/users/${user.user_id}`, {
        method: "PATCH",
        body: { unlock: true },
      });
      setNotice(`Unlocked account ${user.email}.`);
      await loadAll();
    } catch (err) {
      setActionError(err);
    }
  };

  const handleConfirmRevokeSessions = async () => {
    if (!revokeUser) return;
    setConfirmBusy(true);
    setDialogError(null);
    try {
      await apiRequest(`/api/v1/admin/users/${revokeUser.user_id}/sessions`, {
        method: "DELETE",
      });
      setNotice(`Revoked all sessions for ${revokeUser.email}.`);
      setRevokeUser(null);
    } catch (err) {
      setDialogError(err);
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleMfaResetSubmit = async (ticketRef: string, reason: string) => {
    if (!mfaResetTarget) return;
    setConfirmBusy(true);
    setDialogError(null);
    try {
      await apiRequest(`/api/v1/admin/users/${mfaResetTarget.user_id}/mfa-reset`, {
        method: "POST",
        body: { ticket_ref: ticketRef, reason },
      });
      setNotice(
        mfaResetTarget.platform_role === "admin"
          ? `Dual-control MFA reset request created for ${mfaResetTarget.email}.`
          : `MFA reset completed for ${mfaResetTarget.email}. All sessions revoked.`,
      );
      setMfaResetTarget(null);
      await loadAll();
    } catch (err) {
      setDialogError(err);
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleResetDecision = async (reqId: string, decision: "approve" | "reject") => {
    setActionError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/v1/admin/mfa-reset-requests/${reqId}/${decision}`, {
        method: "POST",
      });
      setNotice(
        decision === "approve"
          ? "Dual-control MFA reset approved and executed."
          : "MFA reset request rejected.",
      );
      await loadAll();
    } catch (err) {
      setActionError(err);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading admin console...
      </p>
    );
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-4">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Admin Console
        </h1>
        <ErrorBanner error={loadError} />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Admin Console — Users &amp; Kill Switch
        </h1>
        <p className="mt-1 text-sm text-[#93a4bc]">
          Every user mutation requires fresh MFA step-up. Admin MFA resets require dual-control
          approval by a second Administrator.
        </p>
      </div>

      <AdminTabs active="users" navigate={navigate} />

      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}
      <ErrorBanner error={actionError} />

      <section className="bl-card flex flex-col gap-4" aria-labelledby="gks-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="gks-heading" className="text-lg font-semibold text-[#e6edf6]">
              Global Stop-All Kill Switch
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Engaging Global Stop-All halts outbound traffic across ALL projects immediately without
              step-up. Resuming requires fresh MFA step-up and an audited reason.
            </p>
          </div>
          <StatusBadge
            tone={killSwitch?.stopped ? "danger" : "ok"}
            label={killSwitch?.stopped ? "GLOBAL STOP-ALL ACTIVE" : "Global traffic active"}
          />
        </div>
        <div className="flex flex-wrap gap-3 items-end">
          <button
            type="button"
            className="bl-btn bl-btn-danger"
            disabled={ksBusy}
            onClick={() => void handleGlobalStopAll()}
          >
            Engage Global Stop-All
          </button>
          {killSwitch?.stopped ? (
            <form onSubmit={handleGlobalResume} className="flex flex-wrap items-end gap-2 flex-1 min-w-[16rem]">
              <div className="flex flex-col gap-1 flex-1">
                <label htmlFor="global-resume-reason" className="text-xs font-semibold text-[#c7d4e6]">
                  Resume reason (step-up required)
                </label>
                <input
                  id="global-resume-reason"
                  type="text"
                  className="bl-input"
                  required
                  maxLength={500}
                  value={resumeReason}
                  onChange={(e) => setResumeReason(e.target.value)}
                />
              </div>
              <button type="submit" className="bl-btn bl-btn-primary" disabled={ksBusy}>
                Resume global traffic
              </button>
            </form>
          ) : null}
        </div>
      </section>

      <section className="bl-card flex flex-col gap-4" aria-labelledby="create-user-heading">
        <h2 id="create-user-heading" className="text-lg font-semibold text-[#e6edf6]">
          Create User Account
        </h2>
        <form onSubmit={handleCreateUser} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div className="flex flex-col gap-1">
            <label htmlFor="new-user-email" className="text-xs font-semibold text-[#c7d4e6]">
              Email
            </label>
            <input
              id="new-user-email"
              type="email"
              className="bl-input"
              required
              autoComplete="off"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
            />
          </div>
          <PasswordInput
            id="new-user-password"
            name="new_user_password"
            label="Initial password (min 12 chars)"
            autoComplete="new-password"
            minLength={12}
            value={newPassword}
            onChange={(val) => setNewPassword(val)}
          />
          <div className="flex flex-col gap-1">
            <label htmlFor="new-user-role" className="text-xs font-semibold text-[#c7d4e6]">
              Platform Role
            </label>
            <select
              id="new-user-role"
              className="bl-select"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as PlatformRole)}
            >
              <option value="standard">Standard</option>
              <option value="auditor">Auditor</option>
              <option value="admin">Admin</option>
            </select>
          </div>
          <button type="submit" className="bl-btn bl-btn-primary" disabled={creating}>
            {creating ? "Creating..." : "Create user"}
          </button>
        </form>
      </section>

      <section className="flex flex-col gap-3" aria-labelledby="users-table-heading">
        <h2 id="users-table-heading" className="text-lg font-semibold text-[#e6edf6]">
          Users
        </h2>
        <div tabIndex={0} role="region" aria-labelledby="users-table-caption" className="table-wrapper">
          <table className="bl-table">
            <caption id="users-table-caption">Platform user accounts</caption>
            <thead>
              <tr>
                <th scope="col">Email</th>
                <th scope="col">Role</th>
                <th scope="col">Status</th>
                <th scope="col">MFA</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const isLocked =
                  Boolean(u.locked_until && new Date(u.locked_until) > new Date()) ||
                  (u.failed_attempts ?? 0) > 0;
                return (
                  <tr key={u.user_id}>
                    <th scope="row">
                      <div className="flex flex-col gap-0.5">
                        <span>{u.email}</span>
                        {u.user_id === me?.user_id ? (
                          <span className="text-[11px] font-normal text-sky-300">(You)</span>
                        ) : null}
                      </div>
                    </th>
                    <td data-label="Role">
                      <select
                        aria-label={`Platform role for ${u.email}`}
                        className="bl-select max-w-[9rem]"
                        value={u.platform_role}
                        onChange={(e) => {
                          const nextRole = e.target.value as PlatformRole;
                          if (nextRole === u.platform_role) return;
                          setDialogError(null);
                          setPendingPatch({
                            user: u,
                            platform_role: nextRole,
                            title: `Change role for ${u.email}?`,
                            description: `Changing platform role from ${u.platform_role} to ${nextRole} immediately revokes all active sessions and proxy credentials for this user (and is blocked if they are the last active Admin). Requires MFA step-up.`,
                            confirmLabel: "Change role",
                          });
                        }}
                      >
                        <option value="standard">standard</option>
                        <option value="auditor">auditor</option>
                        <option value="admin">admin</option>
                      </select>
                    </td>
                    <td data-label="Status">
                      <div className="flex flex-wrap gap-1.5 items-center">
                        <StatusBadge
                          tone={u.status === "active" ? "ok" : "danger"}
                          label={u.status}
                        />
                        {isLocked ? (
                          <StatusBadge
                            tone="warn"
                            label={`Locked (${u.failed_attempts ?? 0} fails)`}
                          />
                        ) : null}
                      </div>
                    </td>
                    <td data-label="MFA">
                      <StatusBadge
                        tone={u.mfa_enrolled ? "ok" : "warn"}
                        label={u.mfa_enrolled ? "Enrolled" : "Pending"}
                      />
                    </td>
                    <td data-label="Actions">
                      <div className="flex flex-wrap gap-1.5">
                        {isLocked ? (
                          <button
                            type="button"
                            className="bl-btn bl-btn-secondary"
                            onClick={() => void handleUnlockUser(u)}
                          >
                            Unlock
                          </button>
                        ) : null}
                        {u.status === "active" ? (
                          <button
                            type="button"
                            className="bl-btn bl-btn-danger"
                            aria-label={`Disable ${u.email}`}
                            onClick={() => {
                              setDialogError(null);
                              setPendingPatch({
                                user: u,
                                status: "disabled",
                                title: `Disable ${u.email}?`,
                                description:
                                  "Disabling immediately revokes all active sessions and proxy credentials and prevents sign-in. Blocked if this is the last active Admin. Requires MFA step-up.",
                                confirmLabel: "Disable user",
                              });
                            }}
                          >
                            Disable
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="bl-btn bl-btn-secondary"
                            aria-label={`Reactivate ${u.email}`}
                            onClick={() => {
                              setDialogError(null);
                              setPendingPatch({
                                user: u,
                                status: "active",
                                title: `Reactivate ${u.email}?`,
                                description:
                                  "Restores sign-in access for this account. Existing MFA enrollment remains required. Requires MFA step-up.",
                                confirmLabel: "Reactivate user",
                              });
                            }}
                          >
                            Reactivate
                          </button>
                        )}
                        <button
                          type="button"
                          className="bl-btn bl-btn-secondary"
                          aria-label={`Revoke sessions for ${u.email}`}
                          onClick={() => {
                            setDialogError(null);
                            setRevokeUser(u);
                          }}
                        >
                          Revoke sessions
                        </button>
                        <button
                          type="button"
                          className="bl-btn bl-btn-danger"
                          aria-label={`Reset MFA for ${u.email}`}
                          onClick={() => {
                            setDialogError(null);
                            setMfaResetTarget(u);
                          }}
                        >
                          Reset MFA
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="flex flex-col gap-3" aria-labelledby="reset-reqs-heading">
        <h2 id="reset-reqs-heading" className="text-lg font-semibold text-[#e6edf6]">
          Dual-Control Admin MFA Reset Requests
        </h2>
        <div tabIndex={0} role="region" aria-labelledby="reset-reqs-caption" className="table-wrapper">
          <table className="bl-table">
            <caption id="reset-reqs-caption">Pending and historical Admin MFA reset requests</caption>
            <thead>
              <tr>
                <th scope="col">Target Email</th>
                <th scope="col">Ticket</th>
                <th scope="col">Reason</th>
                <th scope="col">Status</th>
                <th scope="col">Expires (UTC)</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {requests.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-sm text-[#93a4bc]">
                    No Admin MFA reset requests recorded.
                  </td>
                </tr>
              ) : (
                requests.map((req) => {
                  const isSelf = req.requested_by_id === me?.user_id;
                  return (
                    <tr key={req.request_id}>
                      <th scope="row">{req.target_email}</th>
                      <td data-label="Ticket" className="bl-mono text-xs">{req.ticket_ref}</td>
                      <td data-label="Reason" className="text-xs">{req.reason}</td>
                      <td data-label="Status">
                        <StatusBadge
                          tone={
                            req.status === "pending"
                              ? "accent"
                              : req.status === "approved" || req.status === "executed"
                                ? "ok"
                                : "neutral"
                          }
                          label={req.status}
                        />
                      </td>
                      <td data-label="Expires (UTC)" className="text-xs">
                        {formatUtc(req.expires_at)}
                      </td>
                      <td data-label="Actions">
                        {req.status === "pending" ? (
                          <div className="flex flex-wrap gap-1.5 items-center">
                            <button
                              type="button"
                              className="bl-btn bl-btn-primary"
                              disabled={isSelf}
                              title={isSelf ? "A different Admin must approve this request" : undefined}
                              onClick={() => void handleResetDecision(req.request_id, "approve")}
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              className="bl-btn bl-btn-danger"
                              disabled={isSelf}
                              onClick={() => void handleResetDecision(req.request_id, "reject")}
                            >
                              Reject
                            </button>
                            {isSelf ? (
                              <span className="text-[11px] text-amber-200">
                                2nd Admin required
                              </span>
                            ) : null}
                          </div>
                        ) : (
                          <span className="text-xs text-[#93a4bc]">Decided</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ConfirmDialog
        open={Boolean(pendingPatch)}
        title={pendingPatch?.title || "Confirm change"}
        description={pendingPatch?.description || ""}
        confirmLabel={pendingPatch?.confirmLabel || "Confirm"}
        danger={pendingPatch?.status !== "active"}
        error={dialogError}
        busy={confirmBusy}
        onConfirm={handleConfirmPatch}
        onClose={() => setPendingPatch(null)}
      />

      <ConfirmDialog
        open={Boolean(revokeUser)}
        title={`Revoke all sessions for ${revokeUser?.email}?`}
        description="Immediately terminates all active browser sessions, WebSockets, and proxy credentials for this user within 5 seconds. Requires MFA step-up."
        confirmLabel="Revoke all sessions"
        error={dialogError}
        busy={confirmBusy}
        onConfirm={handleConfirmRevokeSessions}
        onClose={() => setRevokeUser(null)}
      />

      <MfaResetDialog
        user={mfaResetTarget}
        busy={confirmBusy}
        error={dialogError}
        onConfirm={handleMfaResetSubmit}
        onClose={() => setMfaResetTarget(null)}
      />
    </div>
  );
}
