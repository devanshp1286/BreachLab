import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ApiError, apiRequest } from "../lib/api";
import type {
  AdminUserSummary,
  MintedProxyCredential,
  ProjectKillSwitchState,
  ProjectMember,
  ProjectRole,
  ProjectSummary,
  ProxyCredentialSummary,
} from "../lib/types";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

function formatUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function ProjectOverviewPage({
  projectId,
  navigate,
}: {
  projectId: string;
  navigate: (to: string) => void;
}) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const isAuditor = me?.platform_role === "auditor";

  const [project, setProject] = useState<ProjectSummary | null>(null);
  const [members, setMembers] = useState<ProjectMember[]>([]);
  const [adminUsers, setAdminUsers] = useState<AdminUserSummary[]>([]);
  const [killSwitch, setKillSwitch] = useState<ProjectKillSwitchState | null>(null);
  const [creds, setCreds] = useState<ProxyCredentialSummary[]>([]);
  const [mintedSecret, setMintedSecret] = useState<MintedProxyCredential | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Settings form
  const [editName, setEditName] = useState("");
  const [editDesc, setEditDesc] = useState("");
  const [editMaxDays, setEditMaxDays] = useState("90");
  const [editUnredacted, setEditUnredacted] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);

  // Members form
  const [newMemberUserId, setNewMemberUserId] = useState("");
  const [newMemberRole, setNewMemberRole] = useState<ProjectRole>("tester");
  const [addingMember, setAddingMember] = useState(false);
  const [memberToRemove, setMemberToRemove] = useState<ProjectMember | null>(null);

  // Lifecycle dialogs
  const [archiveOpen, setArchiveOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [lifecycleBusy, setLifecycleBusy] = useState(false);
  const [lifecycleError, setLifecycleError] = useState<unknown>(null);

  // Legal hold form (Admin only)
  const [holdReason, setHoldReason] = useState("");
  const [holdBusy, setHoldBusy] = useState(false);

  // Kill-switch resume reason
  const [resumeReason, setResumeReason] = useState("");
  const [ksBusy, setKsBusy] = useState(false);

  const isOwnerOrAdmin = isAdmin || project?.project_role === "project_owner";
  const canStopAll =
    isAdmin || project?.project_role === "project_owner" || project?.project_role === "tester";
  const canUseProxyCreds = canStopAll;

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      setEditName(p.name);
      setEditDesc(p.description || "");
      setEditMaxDays(String(p.max_authz_days));
      setEditUnredacted(Boolean(p.unredacted_export_enabled));

      if (!isAuditor) {
        const [memRes, ksRes] = await Promise.all([
          apiRequest<{ members: ProjectMember[] }>(`/api/v1/projects/${projectId}/members`),
          apiRequest<ProjectKillSwitchState>(`/api/v1/projects/${projectId}/kill-switch`),
        ]);
        setMembers(memRes.members);
        setKillSwitch(ksRes);

        const canCred =
          isAdmin || p.project_role === "project_owner" || p.project_role === "tester";
        if (canCred) {
          try {
            const credRes = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
              `/api/v1/projects/${projectId}/proxy-credentials`,
            );
            setCreds(credRes.credentials);
          } catch {
            setCreds([]);
          }
        }
      } else {
        setMembers([]);
        setKillSwitch(null);
        setCreds([]);
      }

      if (isAdmin) {
        try {
          const usersRes = await apiRequest<{ users: AdminUserSummary[] }>("/api/v1/admin/users");
          setAdminUsers(usersRes.users.filter((u) => u.status === "active"));
        } catch {
          setAdminUsers([]);
        }
      }
    } catch (err) {
      setError(err);
      setProject(null);
    } finally {
      setLoading(false);
    }
  }, [isAdmin, isAuditor, projectId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setSavingSettings(true);
    try {
      const payload: Record<string, unknown> = {
        name: editName.trim(),
        description: editDesc.trim() || null,
      };
      if (isAdmin) {
        payload.max_authz_days = Number(editMaxDays);
        payload.unredacted_export_enabled = editUnredacted;
      }
      const updated = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`, {
        method: "PATCH",
        body: payload,
      });
      setProject((prev) => (prev ? { ...prev, ...updated } : updated));
      setNotice("Project settings saved.");
    } catch (err) {
      setActionError(err);
    } finally {
      setSavingSettings(false);
    }
  };

  const handleLegalHold = async (enable: boolean) => {
    setActionError(null);
    setNotice(null);
    setHoldBusy(true);
    try {
      const updated = await apiRequest<ProjectSummary>(
        `/api/v1/projects/${projectId}/legal-hold`,
        {
          method: "POST",
          body: { enabled: enable, reason: holdReason.trim() },
        },
      );
      setProject((prev) => (prev ? { ...prev, ...updated } : updated));
      setHoldReason("");
      setNotice(enable ? "Legal hold placed." : "Legal hold lifted.");
    } catch (err) {
      setActionError(err);
    } finally {
      setHoldBusy(false);
    }
  };

  const handleArchive = async () => {
    setLifecycleError(null);
    setLifecycleBusy(true);
    try {
      const updated = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}/archive`, {
        method: "POST",
      });
      setProject((prev) => (prev ? { ...prev, ...updated } : updated));
      setArchiveOpen(false);
      setNotice("Project archived.");
    } catch (err) {
      setLifecycleError(err);
    } finally {
      setLifecycleBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!project) return;
    setLifecycleError(null);
    setLifecycleBusy(true);
    try {
      await apiRequest(`/api/v1/projects/${projectId}`, {
        method: "DELETE",
        body: { confirm_slug: project.slug },
      });
      setDeleteOpen(false);
      navigate("/projects");
    } catch (err) {
      setLifecycleError(err);
    } finally {
      setLifecycleBusy(false);
    }
  };

  const handleAddMember = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setAddingMember(true);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/members`, {
        method: "POST",
        body: { user_id: newMemberUserId.trim(), role: newMemberRole },
      });
      setNewMemberUserId("");
      setNotice("Member added to project.");
      await loadAll();
    } catch (err) {
      setActionError(err);
    } finally {
      setAddingMember(false);
    }
  };

  const handleRoleChange = async (member: ProjectMember, role: ProjectRole) => {
    setActionError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/members/${member.user_id}`, {
        method: "PATCH",
        body: { role },
      });
      setNotice(`Updated role for ${member.email}.`);
      await loadAll();
    } catch (err) {
      setActionError(err);
    }
  };

  const handleRemoveMember = async () => {
    if (!memberToRemove) return;
    setLifecycleError(null);
    setLifecycleBusy(true);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/members/${memberToRemove.user_id}`, {
        method: "DELETE",
      });
      setNotice(`Removed ${memberToRemove.email} from project.`);
      setMemberToRemove(null);
      await loadAll();
    } catch (err) {
      setLifecycleError(err);
    } finally {
      setLifecycleBusy(false);
    }
  };

  const handleStopAll = async () => {
    setActionError(null);
    setNotice(null);
    setKsBusy(true);
    try {
      const res = await apiRequest<ProjectKillSwitchState>(
        `/api/v1/projects/${projectId}/stop-all`,
        { method: "POST", body: { reason: "Engaged from Project Overview" } },
      );
      setKillSwitch(res);
      setNotice("Project Stop-All engaged.");
    } catch (err) {
      setActionError(err);
    } finally {
      setKsBusy(false);
    }
  };

  const handleResume = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setKsBusy(true);
    try {
      const res = await apiRequest<ProjectKillSwitchState>(
        `/api/v1/projects/${projectId}/resume`,
        { method: "POST", body: { reason: resumeReason.trim() } },
      );
      setKillSwitch(res);
      setResumeReason("");
      setNotice("Project Stop-All resumed.");
    } catch (err) {
      setActionError(err);
    } finally {
      setKsBusy(false);
    }
  };

  const handleMintCred = async () => {
    setActionError(null);
    setNotice(null);
    try {
      const minted = await apiRequest<MintedProxyCredential>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
        { method: "POST" },
      );
      setMintedSecret(minted);
      const credRes = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
      );
      setCreds(credRes.credentials);
    } catch (err) {
      setActionError(err);
    }
  };

  const handleRevokeCred = async (credId: string) => {
    setActionError(null);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/proxy-credentials/${credId}`, {
        method: "DELETE",
      });
      setMintedSecret((prev) => (prev?.credential_id === credId ? null : prev));
      const credRes = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
      );
      setCreds(credRes.credentials);
    } catch (err) {
      setActionError(err);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading project...
      </p>
    );
  }

  if (error || !project) {
    const isNotFound = error instanceof ApiError && error.status === 404;
    return (
      <div className="flex flex-col gap-4">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          {isNotFound ? "Project not found" : "Unable to load project"}
        </h1>
        <ErrorBanner error={error} />
        <a
          href="/projects"
          onClick={(e) => {
            e.preventDefault();
            navigate("/projects");
          }}
          className="text-sm text-sky-300 hover:text-sky-200 underline underline-offset-2 self-start"
        >
          Back to Projects
        </a>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <a
            href="/projects"
            onClick={(e) => {
              e.preventDefault();
              navigate("/projects");
            }}
            className="text-xs text-sky-300 hover:text-sky-200 underline underline-offset-2"
          >
            &larr; Back to Projects
          </a>
          <h1 id="main-heading" tabIndex={-1} className="mt-1 text-2xl font-semibold text-[#e6edf6]">
            {project.name}
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc] bl-mono">{project.slug}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={project.status === "active" ? "ok" : "neutral"} label={project.status} />
          <StatusBadge tone="accent" label={`Scope v${project.target_scope_version}`} />
          {project.legal_hold ? <StatusBadge tone="warn" label="Legal hold active" /> : null}
          {killSwitch?.effective_stopped ? (
            <StatusBadge tone="danger" label="STOPPED" />
          ) : killSwitch ? (
            <StatusBadge tone="ok" label="Traffic permitted by switch" />
          ) : null}
        </div>
      </div>

      <ProjectTabs
        projectId={projectId}
        active="overview"
        projectRole={project.project_role}
        navigate={navigate}
      />

      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}
      <ErrorBanner error={actionError} />

      <section className="bl-card flex flex-col gap-3" aria-labelledby="overview-meta-heading">
        <h2 id="overview-meta-heading" className="text-lg font-semibold text-[#e6edf6]">
          Overview
        </h2>
        {project.description ? (
          <p className="text-sm text-[#c7d4e6]">{project.description}</p>
        ) : (
          <p className="text-sm text-[#93a4bc]">No description provided.</p>
        )}
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-2 border-t border-[#263244] text-sm">
          <div>
            <dt className="text-xs uppercase tracking-wide text-[#93a4bc]">Scope Hash</dt>
            <dd className="mt-1 bl-mono text-xs break-all text-[#e6edf6]">
              {project.scope_hash.slice(0, 16)}&hellip;
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wide text-[#93a4bc]">Max Authz Window</dt>
            <dd className="mt-1 text-[#e6edf6]">{project.max_authz_days} days</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wide text-[#93a4bc]">Legal Hold</dt>
            <dd className="mt-1 text-[#e6edf6]">
              {project.legal_hold ? project.legal_hold_reason || "Active" : "None"}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wide text-[#93a4bc]">Created</dt>
            <dd className="mt-1 text-xs text-[#e6edf6]">{formatUtc(project.created_at)}</dd>
          </div>
        </dl>
      </section>

      {isAuditor ? (
        <div className="bl-card text-sm text-[#93a4bc]">
          Auditor role provides read-only project metadata access. Members, proxy credentials, and
          project mutations are hidden.
        </div>
      ) : (
        <>
          <section className="bl-card flex flex-col gap-4" aria-labelledby="members-heading">
            <div>
              <h2 id="members-heading" className="text-lg font-semibold text-[#e6edf6]">
                Members
              </h2>
              <p className="text-sm text-[#93a4bc]">
                Up to 50 members per project. Removing or downgrading a member revokes their proxy
                credentials and closes their project WebSockets within 5 seconds.
              </p>
            </div>

            {isOwnerOrAdmin ? (
              <form
                onSubmit={handleAddMember}
                className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end border border-[#263244] rounded-lg p-4 bg-[#0b1016]"
              >
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="add-member-user" className="text-xs font-semibold text-[#c7d4e6]">
                    {isAdmin ? "User" : "User UUID"}
                  </label>
                  {isAdmin && adminUsers.length > 0 ? (
                    <select
                      id="add-member-user"
                      className="bl-select"
                      required
                      value={newMemberUserId}
                      onChange={(e) => setNewMemberUserId(e.target.value)}
                    >
                      <option value="">Select a user...</option>
                      {adminUsers.map((u) => (
                        <option key={u.user_id} value={u.user_id}>
                          {u.email} ({u.platform_role})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      id="add-member-user"
                      type="text"
                      className="bl-input bl-mono text-sm"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={newMemberUserId}
                      onChange={(e) => setNewMemberUserId(e.target.value)}
                    />
                  )}
                </div>

                <div className="flex flex-col gap-1.5">
                  <label htmlFor="add-member-role" className="text-xs font-semibold text-[#c7d4e6]">
                    Project Role
                  </label>
                  <select
                    id="add-member-role"
                    className="bl-select"
                    value={newMemberRole}
                    onChange={(e) => setNewMemberRole(e.target.value as ProjectRole)}
                  >
                    <option value="project_owner">Project Owner</option>
                    <option value="tester">Tester</option>
                    <option value="viewer">Viewer</option>
                  </select>
                </div>

                <button type="submit" className="bl-btn bl-btn-primary" disabled={addingMember}>
                  {addingMember ? "Adding..." : "Add member"}
                </button>
              </form>
            ) : null}

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="members-table-caption"
              className="table-wrapper"
            >
              <table className="bl-table">
                <caption id="members-table-caption">Assigned project members</caption>
                <thead>
                  <tr>
                    <th scope="col">Email</th>
                    <th scope="col">Platform Role</th>
                    <th scope="col">Project Role</th>
                    <th scope="col">Added</th>
                    {isOwnerOrAdmin ? <th scope="col">Actions</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {members.length === 0 ? (
                    <tr>
                      <td colSpan={isOwnerOrAdmin ? 5 : 4} className="text-sm text-[#93a4bc]">
                        No members assigned yet.
                      </td>
                    </tr>
                  ) : (
                    members.map((m) => (
                      <tr key={m.user_id}>
                        <th scope="row">{m.email}</th>
                        <td data-label="Platform Role">
                          <StatusBadge tone="neutral" label={m.platform_role} />
                        </td>
                        <td data-label="Project Role">
                          {isOwnerOrAdmin ? (
                            <select
                              aria-label={`Role for ${m.email}`}
                              className="bl-select max-w-[11rem]"
                              value={m.role}
                              onChange={(e) =>
                                void handleRoleChange(m, e.target.value as ProjectRole)
                              }
                            >
                              <option value="project_owner">Project Owner</option>
                              <option value="tester">Tester</option>
                              <option value="viewer">Viewer</option>
                            </select>
                          ) : (
                            <StatusBadge tone="accent" label={m.role} />
                          )}
                        </td>
                        <td data-label="Added" className="text-xs text-[#c7d4e6]">
                          {formatUtc(m.added_at)}
                        </td>
                        {isOwnerOrAdmin ? (
                          <td data-label="Actions">
                            <button
                              type="button"
                              className="bl-btn bl-btn-danger"
                              aria-label={`Remove ${m.email}`}
                              onClick={() => {
                                setLifecycleError(null);
                                setMemberToRemove(m);
                              }}
                            >
                              Remove
                            </button>
                          </td>
                        ) : null}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {canStopAll ? (
              <section className="bl-card flex flex-col gap-4" aria-labelledby="ks-heading">
                <h2 id="ks-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Project Kill Switch
                </h2>
                <p className="text-sm text-[#93a4bc]">
                  Stop-All halts outbound project traffic immediately. Resuming requires an Owner or
                  Admin with MFA step-up.
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={killSwitch?.stopped ? "danger" : "ok"}
                    label={killSwitch?.stopped ? "Project stopped" : "Project active"}
                  />
                  {killSwitch?.global_stopped ? (
                    <StatusBadge tone="danger" label="Global Stop-All active" />
                  ) : null}
                </div>
                <button
                  type="button"
                  className="bl-btn bl-btn-danger self-start"
                  disabled={ksBusy}
                  onClick={() => void handleStopAll()}
                >
                  Engage Stop-All
                </button>
                {isOwnerOrAdmin && killSwitch?.stopped ? (
                  <form onSubmit={handleResume} className="flex flex-col gap-2 pt-2 border-t border-[#263244]">
                    <label htmlFor="ks-resume-reason" className="text-xs font-semibold text-[#c7d4e6]">
                      Reason to resume
                    </label>
                    <input
                      id="ks-resume-reason"
                      type="text"
                      className="bl-input"
                      required
                      maxLength={500}
                      value={resumeReason}
                      onChange={(e) => setResumeReason(e.target.value)}
                    />
                    <button
                      type="submit"
                      className="bl-btn bl-btn-primary self-start"
                      disabled={ksBusy}
                    >
                      Resume project
                    </button>
                  </form>
                ) : null}
              </section>
            ) : null}

            {canUseProxyCreds ? (
              <section className="bl-card flex flex-col gap-4" aria-labelledby="creds-heading">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 id="creds-heading" className="text-lg font-semibold text-[#e6edf6]">
                    Proxy Credentials
                  </h2>
                  <button
                    type="button"
                    className="bl-btn bl-btn-secondary"
                    onClick={() => void handleMintCred()}
                  >
                    Rotate / mint credential
                  </button>
                </div>
                <p className="text-sm text-[#93a4bc]">
                  Single active revocable credential per user/project (12 h max lifetime). Secret
                  is shown once only.
                </p>
                {mintedSecret ? (
                  <div
                    role="status"
                    className="rounded-lg border border-amber-800 bg-[#2a210c] p-3 text-sm text-amber-100 flex flex-col gap-1"
                  >
                    <span className="font-semibold">New credential secret (shown once):</span>
                    <code className="bl-mono text-xs break-all select-all">
                      {mintedSecret.secret}
                    </code>
                  </div>
                ) : null}
                {creds.length === 0 ? (
                  <p className="text-sm text-[#93a4bc]">No active proxy credentials.</p>
                ) : (
                  <ul className="flex flex-col gap-2 list-none p-0 m-0">
                    {creds.map((c) => (
                      <li
                        key={c.credential_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#263244] bg-[#0b1016] px-3 py-2 text-xs"
                      >
                        <div>
                          <span className="bl-mono text-[#e6edf6]">
                            {c.credential_id.slice(0, 8)}
                          </span>{" "}
                          <span className="text-[#93a4bc]">
                            expires {formatUtc(c.expires_at)}
                          </span>
                        </div>
                        {!c.revoked_at ? (
                          <button
                            type="button"
                            className="bl-btn bl-btn-danger"
                            onClick={() => void handleRevokeCred(c.credential_id)}
                          >
                            Revoke
                          </button>
                        ) : (
                          <StatusBadge tone="neutral" label="Revoked" />
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            ) : null}
          </div>

          {isOwnerOrAdmin ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <section className="bl-card flex flex-col gap-4" aria-labelledby="settings-heading">
                <h2 id="settings-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Project Settings
                </h2>
                <form onSubmit={handleSaveSettings} className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="edit-proj-name" className="text-sm font-medium text-[#e6edf6]">
                      Name
                    </label>
                    <input
                      id="edit-proj-name"
                      type="text"
                      className="bl-input"
                      required
                      maxLength={120}
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="edit-proj-desc" className="text-sm font-medium text-[#e6edf6]">
                      Description
                    </label>
                    <textarea
                      id="edit-proj-desc"
                      className="bl-textarea"
                      rows={3}
                      maxLength={1000}
                      value={editDesc}
                      onChange={(e) => setEditDesc(e.target.value)}
                    />
                  </div>
                  {isAdmin ? (
                    <>
                      <div className="flex flex-col gap-1.5">
                        <label
                          htmlFor="edit-max-days"
                          className="text-sm font-medium text-[#e6edf6]"
                        >
                          Max authorization duration (days)
                        </label>
                        <input
                          id="edit-max-days"
                          type="number"
                          className="bl-input"
                          min={1}
                          max={365}
                          required
                          value={editMaxDays}
                          onChange={(e) => setEditMaxDays(e.target.value)}
                        />
                      </div>
                      <div className="flex items-center gap-2">
                        <input
                          id="edit-unredacted"
                          type="checkbox"
                          className="h-4 w-4 accent-sky-400"
                          checked={editUnredacted}
                          onChange={(e) => setEditUnredacted(e.target.checked)}
                        />
                        <label htmlFor="edit-unredacted" className="text-sm text-[#e6edf6]">
                          Allow encrypted unredacted exports
                        </label>
                      </div>
                    </>
                  ) : null}
                  <button
                    type="submit"
                    className="bl-btn bl-btn-primary self-start"
                    disabled={savingSettings}
                  >
                    {savingSettings ? "Saving..." : "Save settings"}
                  </button>
                </form>
              </section>

              <section className="bl-card flex flex-col gap-4" aria-labelledby="lifecycle-heading">
                <h2 id="lifecycle-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Governance &amp; Lifecycle
                </h2>

                {isAdmin ? (
                  <div className="flex flex-col gap-2 pb-4 border-b border-[#263244]">
                    <label htmlFor="legal-hold-reason" className="text-sm font-medium text-[#e6edf6]">
                      Legal hold reason (Admin + step-up)
                    </label>
                    <input
                      id="legal-hold-reason"
                      type="text"
                      className="bl-input"
                      maxLength={500}
                      value={holdReason}
                      onChange={(e) => setHoldReason(e.target.value)}
                    />
                    <div className="flex flex-wrap gap-2">
                      {!project.legal_hold ? (
                        <button
                          type="button"
                          className="bl-btn bl-btn-secondary"
                          disabled={holdBusy || !holdReason.trim()}
                          onClick={() => void handleLegalHold(true)}
                        >
                          Place legal hold
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="bl-btn bl-btn-secondary"
                          disabled={holdBusy || !holdReason.trim()}
                          onClick={() => void handleLegalHold(false)}
                        >
                          Lift legal hold
                        </button>
                      )}
                    </div>
                  </div>
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    className="bl-btn bl-btn-secondary"
                    disabled={project.status === "archived"}
                    onClick={() => {
                      setLifecycleError(null);
                      setArchiveOpen(true);
                    }}
                  >
                    Archive project
                  </button>
                  <button
                    type="button"
                    className="bl-btn bl-btn-danger"
                    onClick={() => {
                      setLifecycleError(null);
                      setDeleteOpen(true);
                    }}
                  >
                    Delete project
                  </button>
                </div>
              </section>
            </div>
          ) : null}
        </>
      )}

      <ConfirmDialog
        open={Boolean(memberToRemove)}
        title="Remove project member?"
        description={
          memberToRemove
            ? `Remove ${memberToRemove.email} from this project? Their proxy credentials and project WebSockets will be revoked within 5 seconds.`
            : ""
        }
        confirmLabel="Remove member"
        error={lifecycleError}
        busy={lifecycleBusy}
        onConfirm={handleRemoveMember}
        onClose={() => setMemberToRemove(null)}
      />

      <ConfirmDialog
        open={archiveOpen}
        title="Archive project?"
        description="Archiving halts active project access and requires MFA step-up. Blocked if legal hold is active."
        confirmLabel="Archive project"
        danger={false}
        error={lifecycleError}
        busy={lifecycleBusy}
        onConfirm={handleArchive}
        onClose={() => setArchiveOpen(false)}
      />

      <ConfirmDialog
        open={deleteOpen}
        title="Soft-delete project?"
        description="Immediately hides this project across API/UI for a 30-day recovery window. Requires MFA step-up and is blocked if legal hold is active."
        confirmLabel="Delete project"
        requireTypedValue={project.slug}
        typedLabel={`Type "${project.slug}" to confirm deletion`}
        error={lifecycleError}
        busy={lifecycleBusy}
        onConfirm={handleDelete}
        onClose={() => setDeleteOpen(false)}
      />
    </div>
  );
}
