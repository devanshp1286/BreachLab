import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiDownload, apiRequest, triggerBlobDownload } from "../lib/api";
import { formatBytes, formatUtc, isoUtcNowOffset, parsePortsCsv } from "../lib/format";
import type {
  AuthorizationRecord,
  ProjectSummary,
  ScopeResponse,
  ScopeScheme,
} from "../lib/types";
import { useAuth } from "../state/auth";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

interface TargetRow {
  key: string;
  rule_type: "include" | "exclude";
  scheme: ScopeScheme;
  host_pattern: string;
  portsText: string;
  path_prefix: string;
}

let tSeq = 1;
function makeKey(): string {
  tSeq += 1;
  return `at-${tSeq}`;
}

function statusTone(status: string): "ok" | "warn" | "danger" | "neutral" | "accent" {
  switch (status) {
    case "active":
      return "ok";
    case "pending":
      return "accent";
    case "revoked":
    case "rejected":
    case "invalidated_scope_change":
      return "danger";
    case "expired":
      return "warn";
    default:
      return "neutral";
  }
}

function ReasonDialog({
  open,
  title,
  warning,
  confirmLabel,
  error,
  busy,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  warning: string;
  confirmLabel: string;
  error: unknown;
  busy: boolean;
  onConfirm: (reason: string) => Promise<void>;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const reasonId = useId();
  const [reason, setReason] = useState("");

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open) {
      setReason("");
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!reason.trim() || busy) return;
    await onConfirm(reason.trim());
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={() => {
        if (open) onClose();
      }}
    >
      <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-4">
        <div>
          <h1 id={titleId} className="text-lg font-semibold text-[#e6edf6]">
            {title}
          </h1>
          <p className="mt-2 rounded-lg border border-red-900 bg-[#2d1419] px-3 py-2 text-sm text-red-100">
            {warning}
          </p>
        </div>
        <ErrorBanner error={error} />
        <div className="flex flex-col gap-1.5">
          <label htmlFor={reasonId} className="text-sm font-medium text-[#e6edf6]">
            Reason (required, recorded in audit log)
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
            disabled={!reason.trim() || busy}
          >
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}

export function AuthorizationsPage({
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
  const [authzList, setAuthzList] = useState<AuthorizationRecord[]>([]);
  const [scope, setScope] = useState<ScopeResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Submission form
  const [targets, setTargets] = useState<TargetRow[]>([
    {
      key: makeKey(),
      rule_type: "include",
      scheme: "https",
      host_pattern: "",
      portsText: "443",
      path_prefix: "/",
    },
  ]);
  const [startAt, setStartAt] = useState(() => isoUtcNowOffset(-5));
  const [expiresAt, setExpiresAt] = useState(() => isoUtcNowOffset(7 * 24 * 60));
  const [modeProxy, setModeProxy] = useState(true);
  const [modeRepeater, setModeRepeater] = useState(false);
  const [extName, setExtName] = useState("");
  const [extOrg, setExtOrg] = useState("");
  const [extRef, setExtRef] = useState("");
  const [submitBusy, setSubmitBusy] = useState(false);

  // Evidence upload state per authorization
  const [selectedFiles, setSelectedFiles] = useState<Record<string, File | null>>({});
  const [uploadingId, setUploadingId] = useState<string | null>(null);

  // Dialogs
  const [rejectTarget, setRejectTarget] = useState<AuthorizationRecord | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<AuthorizationRecord | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const [dialogError, setDialogError] = useState<unknown>(null);

  const canSubmit =
    isAdmin ||
    project?.project_role === "project_owner" ||
    project?.project_role === "tester";
  const canApprove = isAdmin || project?.project_role === "project_owner";
  const canDownloadEvidence = !isAuditor && canSubmit;

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      const authzRes = await apiRequest<{ authorizations: AuthorizationRecord[] }>(
        `/api/v1/projects/${projectId}/authorizations`,
      );
      setAuthzList(authzRes.authorizations);
      if (!isAuditor) {
        try {
          const sc = await apiRequest<ScopeResponse>(`/api/v1/projects/${projectId}/scope`);
          setScope(sc);
        } catch {
          setScope(null);
        }
      }
    } catch (err) {
      setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, [isAuditor, projectId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const prefillFromScope = () => {
    if (!scope || scope.rules.length === 0) {
      setActionError(new Error("Project scope has no rules yet to prefill."));
      return;
    }
    setActionError(null);
    setTargets(
      scope.rules.map((r) => ({
        key: makeKey(),
        rule_type: r.rule_type,
        scheme: r.scheme || "any",
        host_pattern: r.host_pattern,
        portsText: (r.ports || []).join(", "),
        path_prefix: r.path_prefix || "/",
      })),
    );
  };

  const handleSubmitAuthz = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);

    const allowedModes: string[] = [];
    if (modeProxy) allowedModes.push("proxy");
    if (modeRepeater) allowedModes.push("repeater_manual");
    if (allowedModes.length === 0) {
      setActionError(new Error("Select at least one allowed mode."));
      return;
    }

    let compiledTargets;
    try {
      compiledTargets = targets.map((t, idx) => {
        if (!t.host_pattern.trim()) {
          throw new Error(`Target rule ${idx + 1}: host pattern is required.`);
        }
        return {
          rule_type: t.rule_type,
          scheme: t.scheme,
          host_pattern: t.host_pattern.trim(),
          ports: parsePortsCsv(t.portsText, t.rule_type === "exclude"),
          path_prefix: t.path_prefix.trim() || "/",
        };
      });
    } catch (err) {
      setActionError(err);
      return;
    }

    const ext: Record<string, string> = {};
    if (extName.trim()) ext.name = extName.trim();
    if (extOrg.trim()) ext.org = extOrg.trim();
    if (extRef.trim()) ext.reference = extRef.trim();

    setSubmitBusy(true);
    try {
      await apiRequest<AuthorizationRecord>(`/api/v1/projects/${projectId}/authorizations`, {
        method: "POST",
        body: {
          target: compiledTargets,
          start_at: startAt.trim(),
          expires_at: expiresAt.trim(),
          allowed_modes: allowedModes,
          external_authorizer: Object.keys(ext).length > 0 ? ext : null,
        },
      });
      setNotice("Authorization request submitted (status: pending). Upload evidence before approval.");
      setExtName("");
      setExtOrg("");
      setExtRef("");
      await loadAll();
    } catch (err) {
      setActionError(err);
    } finally {
      setSubmitBusy(false);
    }
  };

  const handleUploadEvidence = async (authzId: string) => {
    const file = selectedFiles[authzId];
    if (!file) return;
    setActionError(null);
    setNotice(null);
    setUploadingId(authzId);
    try {
      const form = new FormData();
      form.append("file", file, file.name);
      await apiRequest(`/api/v1/projects/${projectId}/authorizations/${authzId}/evidence`, {
        method: "POST",
        body: form,
      });
      setSelectedFiles((prev) => ({ ...prev, [authzId]: null }));
      setNotice(`Uploaded and encrypted evidence file "${file.name}".`);
      await loadAll();
    } catch (err) {
      setActionError(err);
    } finally {
      setUploadingId(null);
    }
  };

  const handleDownloadEvidence = async (authzId: string, evidenceId: string, fallbackName: string) => {
    setActionError(null);
    try {
      const res = await apiDownload(
        `/api/v1/projects/${projectId}/authorizations/${authzId}/evidence/${evidenceId}/download`,
        { fallbackFilename: fallbackName },
      );
      triggerBlobDownload(res.blob, res.filename);
    } catch (err) {
      setActionError(err);
    }
  };

  const handleApprove = async (authz: AuthorizationRecord) => {
    setActionError(null);
    setNotice(null);
    try {
      await apiRequest(
        `/api/v1/projects/${projectId}/authorizations/${authz.authorization_id}/approve`,
        {
          method: "POST",
          body: {
            expected_scope_version: scope?.target_scope_version ?? null,
            expected_scope_hash: scope?.scope_hash ?? null,
          },
        },
      );
      setNotice(`Authorization ${authz.authorization_id.slice(0, 8)} approved.`);
      await loadAll();
    } catch (err) {
      setActionError(err);
    }
  };

  const handleRejectConfirm = async (reason: string) => {
    if (!rejectTarget) return;
    setDialogBusy(true);
    setDialogError(null);
    try {
      await apiRequest(
        `/api/v1/projects/${projectId}/authorizations/${rejectTarget.authorization_id}/reject`,
        { method: "POST", body: { reason } },
      );
      setRejectTarget(null);
      setNotice("Authorization rejected.");
      await loadAll();
    } catch (err) {
      setDialogError(err);
    } finally {
      setDialogBusy(false);
    }
  };

  const handleRevokeConfirm = async (reason: string) => {
    if (!revokeTarget) return;
    setDialogBusy(true);
    setDialogError(null);
    try {
      await apiRequest(
        `/api/v1/projects/${projectId}/authorizations/${revokeTarget.authorization_id}/revoke`,
        { method: "POST", body: { reason } },
      );
      setRevokeTarget(null);
      setNotice("Authorization revoked. Live connections signaled to close within 5 seconds.");
      await loadAll();
    } catch (err) {
      setDialogError(err);
    } finally {
      setDialogBusy(false);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading authorizations...
      </p>
    );
  }

  if (loadError || !project) {
    return (
      <div className="flex flex-col gap-4">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Authorizations &amp; Evidence
        </h1>
        <ErrorBanner error={loadError} />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <a
            href={`/projects/${projectId}`}
            onClick={(e) => {
              e.preventDefault();
              navigate(`/projects/${projectId}`);
            }}
            className="text-xs text-sky-300 hover:text-sky-200 underline underline-offset-2"
          >
            &larr; {project.name}
          </a>
          <h1 id="main-heading" tabIndex={-1} className="mt-1 text-2xl font-semibold text-[#e6edf6]">
            Authorizations &amp; Evidence
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            Time-bounded testing approvals bound to the project scope hash. Evidence files are
            encrypted at rest and immutable after upload.
          </p>
        </div>
        <StatusBadge tone="accent" label={`Scope v${scope?.target_scope_version ?? project.target_scope_version}`} />
      </div>

      <ProjectTabs
        projectId={projectId}
        active="authorizations"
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

      {canSubmit ? (
        <section className="bl-card flex flex-col gap-4" aria-labelledby="submit-authz-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 id="submit-authz-heading" className="text-lg font-semibold text-[#e6edf6]">
                Submit Authorization Request
              </h2>
              <p className="text-sm text-[#93a4bc]">
                Dates must include an explicit UTC offset (e.g. <code className="bl-mono">Z</code>).
                Maximum window for this project: {project.max_authz_days} days.
              </p>
            </div>
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              onClick={prefillFromScope}
            >
              Prefill from current scope
            </button>
          </div>

          <form onSubmit={handleSubmitAuthz} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              {targets.map((row, idx) => (
                <div
                  key={row.key}
                  className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-lg border border-[#263244] bg-[#0b1016] p-3"
                >
                  <div className="md:col-span-2 flex flex-col gap-1">
                    <label htmlFor={`az-type-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Effect #{idx + 1}
                    </label>
                    <select
                      id={`az-type-${row.key}`}
                      className="bl-select"
                      value={row.rule_type}
                      onChange={(e) =>
                        setTargets((prev) =>
                          prev.map((r) =>
                            r.key === row.key
                              ? { ...r, rule_type: e.target.value as "include" | "exclude" }
                              : r,
                          ),
                        )
                      }
                    >
                      <option value="include">Include</option>
                      <option value="exclude">Exclude</option>
                    </select>
                  </div>
                  <div className="md:col-span-2 flex flex-col gap-1">
                    <label htmlFor={`az-scheme-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Scheme
                    </label>
                    <select
                      id={`az-scheme-${row.key}`}
                      className="bl-select"
                      value={row.scheme}
                      onChange={(e) =>
                        setTargets((prev) =>
                          prev.map((r) =>
                            r.key === row.key ? { ...r, scheme: e.target.value as ScopeScheme } : r,
                          ),
                        )
                      }
                    >
                      <option value="any">any</option>
                      <option value="https">https</option>
                      <option value="http">http</option>
                      <option value="wss">wss</option>
                      <option value="ws">ws</option>
                    </select>
                  </div>
                  <div className="md:col-span-3 flex flex-col gap-1">
                    <label htmlFor={`az-host-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Target Host / CIDR
                    </label>
                    <input
                      id={`az-host-${row.key}`}
                      type="text"
                      className="bl-input bl-mono text-sm"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      value={row.host_pattern}
                      onChange={(e) =>
                        setTargets((prev) =>
                          prev.map((r) =>
                            r.key === row.key ? { ...r, host_pattern: e.target.value } : r,
                          ),
                        )
                      }
                    />
                  </div>
                  <div className="md:col-span-2 flex flex-col gap-1">
                    <label htmlFor={`az-ports-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Ports (CSV)
                    </label>
                    <input
                      id={`az-ports-${row.key}`}
                      type="text"
                      className="bl-input bl-mono text-sm"
                      value={row.portsText}
                      onChange={(e) =>
                        setTargets((prev) =>
                          prev.map((r) =>
                            r.key === row.key ? { ...r, portsText: e.target.value } : r,
                          ),
                        )
                      }
                    />
                  </div>
                  <div className="md:col-span-2 flex flex-col gap-1">
                    <label htmlFor={`az-path-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Path prefix
                    </label>
                    <input
                      id={`az-path-${row.key}`}
                      type="text"
                      className="bl-input bl-mono text-sm"
                      value={row.path_prefix}
                      onChange={(e) =>
                        setTargets((prev) =>
                          prev.map((r) =>
                            r.key === row.key ? { ...r, path_prefix: e.target.value } : r,
                          ),
                        )
                      }
                    />
                  </div>
                  <div className="md:col-span-1 flex justify-end">
                    <button
                      type="button"
                      className="bl-btn bl-btn-danger"
                      disabled={targets.length <= 1}
                      aria-label={`Remove target rule ${idx + 1}`}
                      onClick={() => setTargets((prev) => prev.filter((r) => r.key !== row.key))}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              ))}
              <button
                type="button"
                className="bl-btn bl-btn-secondary self-start"
                onClick={() =>
                  setTargets((prev) => [
                    ...prev,
                    {
                      key: makeKey(),
                      rule_type: "include",
                      scheme: "https",
                      host_pattern: "",
                      portsText: "443",
                      path_prefix: "/",
                    },
                  ])
                }
              >
                Add target rule
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="authz-start" className="text-sm font-medium text-[#e6edf6]">
                  Start time (ISO 8601 UTC)
                </label>
                <input
                  id="authz-start"
                  type="text"
                  className="bl-input bl-mono text-sm"
                  required
                  value={startAt}
                  onChange={(e) => setStartAt(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor="authz-expires" className="text-sm font-medium text-[#e6edf6]">
                  Expiry time (ISO 8601 UTC)
                </label>
                <input
                  id="authz-expires"
                  type="text"
                  className="bl-input bl-mono text-sm"
                  required
                  value={expiresAt}
                  onChange={(e) => setExpiresAt(e.target.value)}
                />
              </div>
            </div>

            <fieldset className="border border-[#263244] rounded-lg p-3 flex flex-wrap gap-6">
              <legend className="text-xs font-semibold text-[#c7d4e6] px-1">Allowed modes</legend>
              <label className="flex items-center gap-2 text-sm text-[#e6edf6]">
                <input
                  type="checkbox"
                  className="h-4 w-4 accent-sky-400"
                  checked={modeProxy}
                  onChange={(e) => setModeProxy(e.target.checked)}
                />
                <span>proxy</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-[#e6edf6]">
                <input
                  type="checkbox"
                  className="h-4 w-4 accent-sky-400"
                  checked={modeRepeater}
                  onChange={(e) => setModeRepeater(e.target.checked)}
                />
                <span>repeater_manual</span>
              </label>
            </fieldset>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="flex flex-col gap-1">
                <label htmlFor="ext-name" className="text-xs font-semibold text-[#c7d4e6]">
                  External authorizer name (optional)
                </label>
                <input
                  id="ext-name"
                  type="text"
                  className="bl-input text-sm"
                  maxLength={200}
                  value={extName}
                  onChange={(e) => setExtName(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="ext-org" className="text-xs font-semibold text-[#c7d4e6]">
                  Organization (optional)
                </label>
                <input
                  id="ext-org"
                  type="text"
                  className="bl-input text-sm"
                  maxLength={200}
                  value={extOrg}
                  onChange={(e) => setExtOrg(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="ext-ref" className="text-xs font-semibold text-[#c7d4e6]">
                  Ticket / contract reference (optional)
                </label>
                <input
                  id="ext-ref"
                  type="text"
                  className="bl-input text-sm"
                  maxLength={200}
                  value={extRef}
                  onChange={(e) => setExtRef(e.target.value)}
                />
              </div>
            </div>

            <button
              type="submit"
              className="bl-btn bl-btn-primary self-start"
              disabled={submitBusy}
            >
              {submitBusy ? "Submitting..." : "Submit authorization"}
            </button>
          </form>
        </section>
      ) : null}

      <section className="flex flex-col gap-4" aria-labelledby="authz-list-heading">
        <h2 id="authz-list-heading" className="text-lg font-semibold text-[#e6edf6]">
          Authorization Records
        </h2>
        {authzList.length === 0 ? (
          <div className="bl-card text-sm text-[#93a4bc]">
            No authorization records exist for this project yet.
          </div>
        ) : (
          authzList.map((az) => {
            const isRequester = az.requester_id === me?.user_id;
            const canUploadHere = az.status === "pending" && isRequester;
            return (
              <article
                key={az.authorization_id}
                className="bl-card flex flex-col gap-4"
                aria-label={`Authorization ${az.authorization_id.slice(0, 8)}`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="bl-mono text-sm font-semibold text-[#e6edf6]">
                      {az.authorization_id.slice(0, 8)}
                    </span>
                    <StatusBadge tone={statusTone(az.effective_status)} label={az.effective_status} />
                    {az.expiring_24h ? (
                      <StatusBadge tone="danger" label="Expires < 24h" />
                    ) : az.expiring_7d ? (
                      <StatusBadge tone="warn" label="Expires < 7d" />
                    ) : null}
                    <StatusBadge
                      tone="neutral"
                      label={`Approved v${az.approved_scope_version} / Eff v${az.effective_scope_version}`}
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {canApprove && az.status === "pending" ? (
                      <>
                        <button
                          type="button"
                          className="bl-btn bl-btn-primary"
                          onClick={() => void handleApprove(az)}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          className="bl-btn bl-btn-danger"
                          onClick={() => {
                            setDialogError(null);
                            setRejectTarget(az);
                          }}
                        >
                          Reject
                        </button>
                      </>
                    ) : null}
                    {canApprove && az.effective_status === "active" ? (
                      <button
                        type="button"
                        className="bl-btn bl-btn-danger"
                        onClick={() => {
                          setDialogError(null);
                          setRevokeTarget(az);
                        }}
                      >
                        Revoke
                      </button>
                    ) : null}
                  </div>
                </div>

                <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div>
                    <dt className="uppercase tracking-wide text-[#93a4bc]">Window (UTC)</dt>
                    <dd className="mt-1 text-[#e6edf6]">
                      {formatUtc(az.start_at)} &rarr; {formatUtc(az.expires_at)}
                    </dd>
                  </div>
                  <div>
                    <dt className="uppercase tracking-wide text-[#93a4bc]">Modes</dt>
                    <dd className="mt-1 bl-mono text-[#e6edf6]">{az.allowed_modes.join(", ")}</dd>
                  </div>
                  <div>
                    <dt className="uppercase tracking-wide text-[#93a4bc]">Approved Hash</dt>
                    <dd className="mt-1 bl-mono text-[#e6edf6]">
                      {az.approved_scope_hash.slice(0, 12)}&hellip;
                    </dd>
                  </div>
                  <div>
                    <dt className="uppercase tracking-wide text-[#93a4bc]">Evidence Count</dt>
                    <dd className="mt-1 text-[#e6edf6]">{az.evidence_count}</dd>
                  </div>
                </dl>

                <div className="flex flex-wrap gap-2 text-xs">
                  {az.target.map((t, i) => (
                    <span
                      key={i}
                      className="rounded border border-[#263244] bg-[#0b1016] px-2 py-1 bl-mono text-[#c7d4e6]"
                    >
                      {t.rule_type} {t.scheme}://{t.host_pattern}
                      {t.ports.length > 0 ? `:[${t.ports.join(",")}]` : ""}
                      {t.path_prefix}
                    </span>
                  ))}
                </div>

                {az.revocation_reason ? (
                  <p className="rounded border border-red-900 bg-[#2d1419] px-3 py-2 text-xs text-red-100">
                    Revoked/rejected reason: {az.revocation_reason}
                  </p>
                ) : null}
                {az.invalidation_reason ? (
                  <p className="rounded border border-red-900 bg-[#2d1419] px-3 py-2 text-xs text-red-100">
                    Invalidated due to scope change: {az.invalidation_reason}
                  </p>
                ) : null}

                {isAuditor ? (
                  <p className="text-xs text-[#93a4bc]">
                    Evidence files are hidden for the Auditor role (metadata count: {az.evidence_count}).
                  </p>
                ) : (
                  <div className="border-t border-[#263244] pt-3 flex flex-col gap-3">
                    <h3 className="text-sm font-semibold text-[#e6edf6]">Evidence Files</h3>
                    {az.evidence && az.evidence.length > 0 ? (
                      <ul className="list-none p-0 m-0 flex flex-col gap-2">
                        {az.evidence.map((ev) => (
                          <li
                            key={ev.evidence_id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#263244] bg-[#0b1016] px-3 py-2 text-xs"
                          >
                            <div className="flex flex-col gap-0.5">
                              <span className="font-semibold text-[#e6edf6]">
                                {ev.original_filename}
                              </span>
                              <span className="text-[#93a4bc] bl-mono">
                                {ev.mime_type} &middot; {formatBytes(ev.size_bytes)} &middot; sha256{" "}
                                {ev.sha256_hex.slice(0, 12)}&hellip;
                              </span>
                            </div>
                            {canDownloadEvidence ? (
                              <button
                                type="button"
                                className="bl-btn bl-btn-secondary"
                                onClick={() =>
                                  void handleDownloadEvidence(
                                    az.authorization_id,
                                    ev.evidence_id,
                                    ev.original_filename,
                                  )
                                }
                              >
                                Download
                              </button>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-xs text-[#93a4bc]">No evidence files uploaded yet.</p>
                    )}

                    {canUploadHere ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <label
                          htmlFor={`ev-file-${az.authorization_id}`}
                          className="visually-hidden"
                        >
                          Evidence file for {az.authorization_id.slice(0, 8)}
                        </label>
                        <input
                          id={`ev-file-${az.authorization_id}`}
                          type="file"
                          className="text-xs text-[#c7d4e6]"
                          accept=".pdf,.txt,.png,.jpg,.jpeg"
                          onChange={(e) => {
                            const f = e.target.files?.[0] ?? null;
                            setSelectedFiles((prev) => ({
                              ...prev,
                              [az.authorization_id]: f,
                            }));
                          }}
                        />
                        <button
                          type="button"
                          className="bl-btn bl-btn-secondary"
                          disabled={
                            !selectedFiles[az.authorization_id] ||
                            uploadingId === az.authorization_id
                          }
                          onClick={() => void handleUploadEvidence(az.authorization_id)}
                        >
                          {uploadingId === az.authorization_id ? "Uploading..." : "Upload evidence"}
                        </button>
                        <span className="text-xs text-[#93a4bc]">
                          PDF, TXT, PNG, or JPEG (max 10 MB; immutable once uploaded).
                        </span>
                      </div>
                    ) : null}
                  </div>
                )}
              </article>
            );
          })
        )}
      </section>

      <ReasonDialog
        open={Boolean(rejectTarget)}
        title="Reject authorization?"
        warning="Rejecting this authorization is permanent. A new authorization request must be submitted if testing is later approved. Requires MFA step-up."
        confirmLabel="Reject authorization"
        error={dialogError}
        busy={dialogBusy}
        onConfirm={handleRejectConfirm}
        onClose={() => setRejectTarget(null)}
      />

      <ReasonDialog
        open={Boolean(revokeTarget)}
        title="Revoke active authorization?"
        warning="Irreversible action: revoking immediately invalidates this authorization, requires MFA step-up, and terminates affected live proxy and WebSocket connections within 5 seconds."
        confirmLabel="Revoke authorization"
        error={dialogError}
        busy={dialogBusy}
        onConfirm={handleRevokeConfirm}
        onClose={() => setRevokeTarget(null)}
      />
    </div>
  );
}
