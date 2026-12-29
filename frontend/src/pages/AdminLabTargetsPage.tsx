import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import { formatUtc, isoUtcNowOffset, parsePortsCsv } from "../lib/format";
import type { LabTargetItem, ProjectSummary } from "../lib/types";
import { AdminTabs } from "../components/AdminTabs";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { StatusBadge } from "../components/StatusBadge";

function EditLabTargetDialog({
  target,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  target: LabTargetItem | null;
  busy: boolean;
  error: unknown;
  onConfirm: (payload: {
    label: string;
    cidr: string;
    ports: number[];
    justification: string;
    expires_at: string | null;
  }) => Promise<void>;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const [label, setLabel] = useState("");
  const [cidr, setCidr] = useState("");
  const [portsText, setPortsText] = useState("");
  const [justification, setJustification] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [localError, setLocalError] = useState<unknown>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (target) {
      setLabel(target.label);
      setCidr(target.cidr);
      setPortsText(target.ports.join(", "));
      setJustification(target.justification);
      setExpiresAt(target.expires_at);
      setLocalError(null);
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [target]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    let ports: number[];
    try {
      ports = parsePortsCsv(portsText, false);
    } catch (err) {
      setLocalError(err);
      return;
    }
    await onConfirm({
      label: label.trim(),
      cidr: cidr.trim(),
      ports,
      justification: justification.trim(),
      expires_at: expiresAt.trim() || null,
    });
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={() => {
        if (target) onClose();
      }}
    >
      <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-3">
        <h1 id={titleId} className="text-lg font-semibold text-[#e6edf6]">
          Edit lab target
        </h1>
        <p className="rounded-lg border border-amber-800 bg-[#2a210c] px-3 py-2 text-xs text-amber-100">
          Warning: widening this CIDR, ports, or expiry invalidates active authorizations for this
          project and closes affected connections within 5 seconds. Requires MFA step-up.
        </p>
        <ErrorBanner error={localError || error} />
        <label className="text-xs font-semibold text-[#c7d4e6]">
          Label
          <input
            type="text"
            className="bl-input mt-1"
            required
            maxLength={120}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
        </label>
        <label className="text-xs font-semibold text-[#c7d4e6]">
          CIDR
          <input
            type="text"
            className="bl-input bl-mono mt-1"
            required
            value={cidr}
            onChange={(e) => setCidr(e.target.value)}
          />
        </label>
        <label className="text-xs font-semibold text-[#c7d4e6]">
          Ports (CSV)
          <input
            type="text"
            className="bl-input bl-mono mt-1"
            required
            value={portsText}
            onChange={(e) => setPortsText(e.target.value)}
          />
        </label>
        <label className="text-xs font-semibold text-[#c7d4e6]">
          Expires at (ISO UTC)
          <input
            type="text"
            className="bl-input bl-mono mt-1 text-sm"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
          />
        </label>
        <label className="text-xs font-semibold text-[#c7d4e6]">
          Justification
          <input
            type="text"
            className="bl-input mt-1"
            required
            maxLength={500}
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
          />
        </label>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            className="bl-btn bl-btn-secondary"
            disabled={busy}
            onClick={() => ref.current?.close()}
          >
            Cancel
          </button>
          <button type="submit" className="bl-btn bl-btn-primary" disabled={busy}>
            {busy ? "Saving..." : "Save changes"}
          </button>
        </div>
      </form>
    </dialog>
  );
}

export function AdminLabTargetsPage({ navigate }: { navigate: (to: string) => void }) {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [filterProjectId, setFilterProjectId] = useState("");
  const [targets, setTargets] = useState<LabTargetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create form
  const [projectId, setProjectId] = useState("");
  const [label, setLabel] = useState("");
  const [cidr, setCidr] = useState("");
  const [portsText, setPortsText] = useState("8080");
  const [justification, setJustification] = useState("");
  const [expiresAt, setExpiresAt] = useState(() => isoUtcNowOffset(30 * 24 * 60));

  const [createConfirmOpen, setCreateConfirmOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<LabTargetItem | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<LabTargetItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [dialogError, setDialogError] = useState<unknown>(null);

  const loadAll = useCallback(async (projFilter: string) => {
    setLoading(true);
    setLoadError(null);
    try {
      const qs = projFilter ? `?project_id=${encodeURIComponent(projFilter)}` : "";
      const [pRes, lRes] = await Promise.all([
        apiRequest<{ projects: ProjectSummary[] }>("/api/v1/projects"),
        apiRequest<{ lab_targets: LabTargetItem[] }>(`/api/v1/admin/lab-targets${qs}`),
      ]);
      setProjects(pRes.projects);
      setTargets(lRes.lab_targets);
      setProjectId((prev) => prev || pRes.projects[0]?.project_id || "");
    } catch (err) {
      setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(filterProjectId);
  }, [filterProjectId, loadAll]);

  const projectNameMap = new Map(projects.map((p) => [p.project_id, p.name]));

  const handleCreateSubmit = (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    try {
      if (!projectId) throw new Error("Select a project for this lab target.");
      if (!label.trim() || !cidr.trim() || !justification.trim()) {
        throw new Error("Label, CIDR, and justification are required.");
      }
      parsePortsCsv(portsText, false);
    } catch (err) {
      setActionError(err);
      return;
    }
    setDialogError(null);
    setCreateConfirmOpen(true);
  };

  const commitCreate = async () => {
    setBusy(true);
    setDialogError(null);
    try {
      const ports = parsePortsCsv(portsText, false);
      const res = await apiRequest<LabTargetItem>(
        `/api/v1/projects/${projectId}/lab-targets`,
        {
          method: "POST",
          body: {
            label: label.trim(),
            cidr: cidr.trim(),
            ports,
            justification: justification.trim(),
            expires_at: expiresAt.trim() || null,
          },
        },
      );
      setCreateConfirmOpen(false);
      setLabel("");
      setCidr("");
      setJustification("");
      const inv = res.invalidated_authz_count ?? 0;
      setNotice(
        inv > 0
          ? `Lab target "${res.label}" added (LAB_OVERRIDE). ${inv} active authorization(s) invalidated.`
          : `Lab target "${res.label}" added (LAB_OVERRIDE).`,
      );
      await loadAll(filterProjectId);
    } catch (err) {
      setDialogError(err);
    } finally {
      setBusy(false);
    }
  };

  const commitEdit = async (payload: {
    label: string;
    cidr: string;
    ports: number[];
    justification: string;
    expires_at: string | null;
  }) => {
    if (!editTarget) return;
    setBusy(true);
    setDialogError(null);
    try {
      const res = await apiRequest<LabTargetItem>(
        `/api/v1/projects/${editTarget.project_id}/lab-targets/${editTarget.target_id}`,
        { method: "PATCH", body: payload },
      );
      setEditTarget(null);
      const inv = res.invalidated_authz_count ?? 0;
      setNotice(
        inv > 0
          ? `Lab target "${res.label}" updated (${res.classification || "updated"}). ${inv} active authorization(s) invalidated.`
          : `Lab target "${res.label}" updated.`,
      );
      await loadAll(filterProjectId);
    } catch (err) {
      setDialogError(err);
    } finally {
      setBusy(false);
    }
  };

  const commitRevoke = async () => {
    if (!revokeTarget) return;
    setBusy(true);
    setDialogError(null);
    try {
      await apiRequest(
        `/api/v1/projects/${revokeTarget.project_id}/lab-targets/${revokeTarget.target_id}`,
        { method: "DELETE" },
      );
      setRevokeTarget(null);
      setNotice(
        `Revoked lab target "${revokeTarget.label}". Live connections signaled to close within 5 seconds.`,
      );
      await loadAll(filterProjectId);
    } catch (err) {
      setDialogError(err);
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading lab targets...
      </p>
    );
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-4">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Admin Lab Targets
        </h1>
        <ErrorBanner error={loadError} />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Admin Console — Lab Targets
        </h1>
        <p className="mt-1 text-sm text-[#93a4bc]">
          Explicitly allowlisted private/RFC1918 CIDR + port overrides for isolated labs. Cloud
          metadata endpoints and BreachLab platform subnets can NEVER be overridden.
        </p>
      </div>

      <AdminTabs active="lab_targets" navigate={navigate} />

      <div
        role="note"
        className="rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-3 text-sm text-amber-100"
      >
        <strong>Warning:</strong> Every lab target creates a{" "}
        <code className="bl-mono">LAB_OVERRIDE</code> audit flag. Adding or widening a lab target
        widens the project&apos;s effective scope, invalidates active authorizations, and terminates
        affected connections within 5 seconds.
      </div>

      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}
      <ErrorBanner error={actionError} />

      <section className="bl-card flex flex-col gap-4" aria-labelledby="add-lab-heading">
        <h2 id="add-lab-heading" className="text-lg font-semibold text-[#e6edf6]">
          Add Lab Target Override
        </h2>
        <form onSubmit={handleCreateSubmit} className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-project" className="text-xs font-semibold text-[#c7d4e6]">
              Project
            </label>
            <select
              id="lt-project"
              className="bl-select"
              required
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
            >
              <option value="">Select project...</option>
              {projects.map((p) => (
                <option key={p.project_id} value={p.project_id}>
                  {p.name} ({p.slug})
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-label" className="text-xs font-semibold text-[#c7d4e6]">
              Label
            </label>
            <input
              id="lt-label"
              type="text"
              className="bl-input"
              required
              maxLength={120}
              placeholder="Isolated Juice Shop"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-cidr" className="text-xs font-semibold text-[#c7d4e6]">
              CIDR
            </label>
            <input
              id="lt-cidr"
              type="text"
              className="bl-input bl-mono"
              required
              placeholder="10.200.0.10/32"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-ports" className="text-xs font-semibold text-[#c7d4e6]">
              Ports (CSV)
            </label>
            <input
              id="lt-ports"
              type="text"
              className="bl-input bl-mono"
              required
              value={portsText}
              onChange={(e) => setPortsText(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-expires" className="text-xs font-semibold text-[#c7d4e6]">
              Expires at (ISO UTC)
            </label>
            <input
              id="lt-expires"
              type="text"
              className="bl-input bl-mono text-sm"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="lt-just" className="text-xs font-semibold text-[#c7d4e6]">
              Justification
            </label>
            <input
              id="lt-just"
              type="text"
              className="bl-input"
              required
              maxLength={500}
              placeholder="Approved internal training lab"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
            />
          </div>
          <div className="md:col-span-3">
            <button type="submit" className="bl-btn bl-btn-primary">
              Add lab target
            </button>
          </div>
        </form>
      </section>

      <section className="flex flex-col gap-3" aria-labelledby="lt-list-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="lt-list-heading" className="text-lg font-semibold text-[#e6edf6]">
            Lab Target Entries
          </h2>
          <div className="flex items-center gap-2">
            <label htmlFor="lt-filter" className="text-xs font-semibold text-[#c7d4e6]">
              Filter by project
            </label>
            <select
              id="lt-filter"
              className="bl-select max-w-[14rem]"
              value={filterProjectId}
              onChange={(e) => setFilterProjectId(e.target.value)}
            >
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.project_id} value={p.project_id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="lt-table-caption" className="table-wrapper">
          <table className="bl-table">
            <caption id="lt-table-caption">Configured lab target overrides</caption>
            <thead>
              <tr>
                <th scope="col">Label</th>
                <th scope="col">Project</th>
                <th scope="col">CIDR / Ports</th>
                <th scope="col">Status</th>
                <th scope="col">Expires (UTC)</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {targets.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-sm text-[#93a4bc]">
                    No lab targets configured.
                  </td>
                </tr>
              ) : (
                targets.map((t) => (
                  <tr key={t.target_id}>
                    <th scope="row">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span>{t.label}</span>
                        <StatusBadge tone="warn" label="LAB_OVERRIDE" />
                      </div>
                    </th>
                    <td data-label="Project" className="text-xs">
                      {projectNameMap.get(t.project_id) || t.project_id.slice(0, 8)}
                    </td>
                    <td data-label="CIDR / Ports" className="bl-mono text-xs">
                      {t.cidr} [{t.ports.join(", ")}]
                    </td>
                    <td data-label="Status">
                      <StatusBadge
                        tone={t.effective_status === "active" ? "ok" : "neutral"}
                        label={t.effective_status}
                      />
                    </td>
                    <td data-label="Expires (UTC)" className="text-xs">
                      {formatUtc(t.expires_at)}
                    </td>
                    <td data-label="Actions">
                      {t.effective_status === "active" ? (
                        <div className="flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            className="bl-btn bl-btn-secondary"
                            aria-label={`Edit lab target ${t.label}`}
                            onClick={() => {
                              setDialogError(null);
                              setEditTarget(t);
                            }}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="bl-btn bl-btn-danger"
                            aria-label={`Revoke lab target ${t.label}`}
                            onClick={() => {
                              setDialogError(null);
                              setRevokeTarget(t);
                            }}
                          >
                            Revoke
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-[#93a4bc]">Inactive</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ConfirmDialog
        open={createConfirmOpen}
        title="Add lab target override?"
        description={`Authorizes ${cidr.trim()} (ports ${portsText.trim()}) with LAB_OVERRIDE auditing. Widening the project scope invalidates active authorizations and requires MFA step-up.`}
        confirmLabel="Add lab target"
        danger={false}
        error={dialogError}
        busy={busy}
        onConfirm={commitCreate}
        onClose={() => setCreateConfirmOpen(false)}
      />

      <EditLabTargetDialog
        target={editTarget}
        busy={busy}
        error={dialogError}
        onConfirm={commitEdit}
        onClose={() => setEditTarget(null)}
      />

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title={`Revoke lab target "${revokeTarget?.label}"?`}
        description="Irreversible action: revoking removes this private-network override, tightens scope, requires MFA step-up, and terminates affected live connections within 5 seconds."
        confirmLabel="Revoke lab target"
        error={dialogError}
        busy={busy}
        onConfirm={commitRevoke}
        onClose={() => setRevokeTarget(null)}
      />
    </div>
  );
}
