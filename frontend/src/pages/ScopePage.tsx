import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ApiError, apiRequest } from "../lib/api";
import { formatUtc, parsePortsCsv } from "../lib/format";
import type {
  LabTargetItem,
  PassthroughResponse,
  ProjectSummary,
  ScopeDiffResponse,
  ScopeResponse,
  ScopeRuleItem,
  ScopeScheme,
} from "../lib/types";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

interface EditableScopeRule {
  key: string;
  rule_type: "include" | "exclude";
  scheme: ScopeScheme;
  host_pattern: string;
  portsText: string;
  path_prefix: string;
}

interface EditablePassthroughRule {
  key: string;
  host_pattern: string;
  portsText: string;
  justification: string;
}

let rowCounter = 1;
function nextKey(prefix: string): string {
  rowCounter += 1;
  return `${prefix}-${rowCounter}`;
}

function toEditableRules(rules: ScopeRuleItem[]): EditableScopeRule[] {
  return rules.map((r) => ({
    key: r.rule_id || nextKey("sr"),
    rule_type: r.rule_type,
    scheme: r.scheme || "any",
    host_pattern: r.host_pattern,
    portsText: (r.ports || []).join(", "),
    path_prefix: r.path_prefix || "/",
  }));
}

function toEditablePassthrough(rules: PassthroughResponse["rules"]): EditablePassthroughRule[] {
  return rules.map((r) => ({
    key: r.rule_id || nextKey("pt"),
    host_pattern: r.host_pattern,
    portsText: (r.ports || []).join(", "),
    justification: r.justification,
  }));
}

function buildScopePayload(rows: EditableScopeRule[]): Array<{
  rule_type: "include" | "exclude";
  scheme: ScopeScheme;
  host_pattern: string;
  ports: number[];
  path_prefix: string;
}> {
  return rows.map((r, idx) => {
    const host = r.host_pattern.trim();
    if (!host) {
      throw new Error(`Scope rule ${idx + 1}: host pattern or CIDR is required.`);
    }
    const allowEmpty = r.rule_type === "exclude";
    let ports: number[];
    try {
      ports = parsePortsCsv(r.portsText, allowEmpty);
    } catch (err) {
      throw new Error(`Scope rule ${idx + 1}: ${err instanceof Error ? err.message : "Invalid ports."}`);
    }
    if (!allowEmpty && ports.length === 0) {
      throw new Error(`Scope rule ${idx + 1}: include rules must specify at least one port.`);
    }
    return {
      rule_type: r.rule_type,
      scheme: r.scheme,
      host_pattern: host,
      ports,
      path_prefix: r.path_prefix.trim() || "/",
    };
  });
}

function classTone(cls: ScopeDiffResponse["classification"]): "ok" | "warn" | "danger" | "neutral" {
  switch (cls) {
    case "widening":
    case "ambiguous":
      return "danger";
    case "tightening":
      return "warn";
    default:
      return "neutral";
  }
}

export function ScopePage({
  projectId,
  navigate,
}: {
  projectId: string;
  navigate: (to: string) => void;
}) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";

  const [project, setProject] = useState<ProjectSummary | null>(null);
  const [scope, setScope] = useState<ScopeResponse | null>(null);
  const [editableRules, setEditableRules] = useState<EditableScopeRule[]>([]);
  const [labTargets, setLabTargets] = useState<LabTargetItem[]>([]);

  const [passthroughHash, setPassthroughHash] = useState("");
  const [editablePt, setEditablePt] = useState<EditablePassthroughRule[]>([]);

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);

  const [scopeError, setScopeError] = useState<unknown>(null);
  const [scopeNotice, setScopeNotice] = useState<string | null>(null);
  const [diffPreview, setDiffPreview] = useState<ScopeDiffResponse | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [confirmWidenOpen, setConfirmWidenOpen] = useState(false);
  const [conflictDetected, setConflictDetected] = useState(false);

  const [ptError, setPtError] = useState<unknown>(null);
  const [ptNotice, setPtNotice] = useState<string | null>(null);
  const [ptConfirmOpen, setPtConfirmOpen] = useState(false);
  const [ptBusy, setPtBusy] = useState(false);

  const canWrite = isAdmin || project?.project_role === "project_owner";

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    setConflictDetected(false);
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      const [sc, pt] = await Promise.all([
        apiRequest<ScopeResponse>(`/api/v1/projects/${projectId}/scope`),
        apiRequest<PassthroughResponse>(`/api/v1/projects/${projectId}/passthrough`),
      ]);
      setScope(sc);
      setEditableRules(toEditableRules(sc.rules));
      setLabTargets(sc.active_lab_targets);
      setDiffPreview(null);
      setPassthroughHash(pt.passthrough_hash);
      setEditablePt(toEditablePassthrough(pt.rules));
    } catch (err) {
      setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const updateRule = (key: string, patch: Partial<EditableScopeRule>) => {
    setEditableRules((prev) => prev.map((r) => (r.key === key ? { ...r, ...patch } : r)));
    setDiffPreview(null);
    setScopeNotice(null);
  };

  const addRule = () => {
    setEditableRules((prev) => [
      ...prev,
      {
        key: nextKey("sr"),
        rule_type: "include",
        scheme: "https",
        host_pattern: "",
        portsText: "443",
        path_prefix: "/",
      },
    ]);
    setDiffPreview(null);
    setScopeNotice(null);
  };

  const removeRule = (key: string) => {
    setEditableRules((prev) => prev.filter((r) => r.key !== key));
    setDiffPreview(null);
    setScopeNotice(null);
  };

  const handlePreviewDiff = async (): Promise<ScopeDiffResponse | null> => {
    setScopeError(null);
    setScopeNotice(null);
    setConflictDetected(false);
    let payloadRules;
    try {
      payloadRules = buildScopePayload(editableRules);
    } catch (err) {
      setScopeError(err);
      return null;
    }
    setPreviewBusy(true);
    try {
      const res = await apiRequest<ScopeDiffResponse>(
        `/api/v1/projects/${projectId}/scope/preview-diff`,
        { method: "POST", body: { rules: payloadRules } },
      );
      setDiffPreview(res);
      return res;
    } catch (err) {
      setScopeError(err);
      return null;
    } finally {
      setPreviewBusy(false);
    }
  };

  const commitScopeSave = async () => {
    if (!scope) return;
    setScopeError(null);
    setScopeNotice(null);
    setConflictDetected(false);
    let payloadRules;
    try {
      payloadRules = buildScopePayload(editableRules);
    } catch (err) {
      setScopeError(err);
      setConfirmWidenOpen(false);
      return;
    }
    setSaveBusy(true);
    try {
      const res = await apiRequest<
        ScopeResponse & {
          classification?: string;
          invalidated_authz_count?: number;
          updated_authz_count?: number;
        }
      >(`/api/v1/projects/${projectId}/scope`, {
        method: "PUT",
        body: { expected_version: scope.target_scope_version, rules: payloadRules },
      });
      setScope((prev) => ({
        project_id: res.project_id,
        target_scope_version: res.target_scope_version,
        scope_hash: res.scope_hash,
        rules: res.rules,
        active_lab_targets: Array.isArray(res.active_lab_targets)
          ? res.active_lab_targets
          : (prev?.active_lab_targets ?? []),
      }));
      setEditableRules(toEditableRules(res.rules));
      if (Array.isArray(res.active_lab_targets)) {
        setLabTargets(res.active_lab_targets);
      }
      setProject((prev) =>
        prev
          ? {
              ...prev,
              target_scope_version: res.target_scope_version,
              scope_hash: res.scope_hash,
            }
          : prev,
      );
      setDiffPreview(null);
      setConfirmWidenOpen(false);
      const inv = res.invalidated_authz_count ?? 0;
      setScopeNotice(
        inv > 0
          ? `Scope updated to v${res.target_scope_version} (${res.classification || "updated"}). ${inv} active authorization(s) invalidated and live connections signaled to close within 5 seconds.`
          : `Scope updated to v${res.target_scope_version} (${res.classification || "updated"}).`,
      );
    } catch (err) {
      setConfirmWidenOpen(false);
      setScopeError(err);
      if (err instanceof ApiError && err.errorCode === "SCOPE_VERSION_CONFLICT") {
        setConflictDetected(true);
      }
    } finally {
      setSaveBusy(false);
    }
  };

  const handleSaveScopeClick = async () => {
    const preview = diffPreview ?? (await handlePreviewDiff());
    if (!preview) return;
    if (preview.invalidates_authorizations) {
      setConfirmWidenOpen(true);
      return;
    }
    await commitScopeSave();
  };

  const updatePtRow = (key: string, patch: Partial<EditablePassthroughRule>) => {
    setEditablePt((prev) => prev.map((r) => (r.key === key ? { ...r, ...patch } : r)));
    setPtNotice(null);
  };

  const addPtRow = () => {
    setEditablePt((prev) => [
      ...prev,
      { key: nextKey("pt"), host_pattern: "", portsText: "443", justification: "" },
    ]);
    setPtNotice(null);
  };

  const removePtRow = (key: string) => {
    setEditablePt((prev) => prev.filter((r) => r.key !== key));
    setPtNotice(null);
  };

  const handlePassthroughSubmit = (e: FormEvent) => {
    e.preventDefault();
    setPtError(null);
    setPtNotice(null);
    try {
      editablePt.forEach((r, idx) => {
        if (!r.host_pattern.trim()) {
          throw new Error(`Pass-through rule ${idx + 1}: host pattern is required.`);
        }
        parsePortsCsv(r.portsText, false);
        if (!r.justification.trim()) {
          throw new Error(`Pass-through rule ${idx + 1}: justification is required.`);
        }
      });
    } catch (err) {
      setPtError(err);
      return;
    }
    setPtConfirmOpen(true);
  };

  const commitPassthrough = async () => {
    setPtBusy(true);
    setPtError(null);
    try {
      const rules = editablePt.map((r) => ({
        host_pattern: r.host_pattern.trim(),
        ports: parsePortsCsv(r.portsText, false),
        justification: r.justification.trim(),
      }));
      const res = await apiRequest<PassthroughResponse>(
        `/api/v1/projects/${projectId}/passthrough`,
        { method: "PUT", body: { rules } },
      );
      setPassthroughHash(res.passthrough_hash);
      setEditablePt(toEditablePassthrough(res.rules));
      setPtConfirmOpen(false);
      setPtNotice("Pass-through rules updated. Active connections to changed hosts close within 5 seconds.");
    } catch (err) {
      setPtConfirmOpen(false);
      setPtError(err);
    } finally {
      setPtBusy(false);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading target scope...
      </p>
    );
  }

  if (loadError || !project || !scope) {
    return (
      <div className="flex flex-col gap-4">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Target Scope &amp; Pass-Through
        </h1>
        <ErrorBanner error={loadError} />
        <a
          href="/projects"
          onClick={(e) => {
            e.preventDefault();
            navigate("/projects");
          }}
          className="text-sm text-sky-300 underline underline-offset-2 self-start"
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
            Target Scope &amp; Pass-Through
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            Allowlist rules are canonicalized and verified server-side. Ambiguous edits are treated
            as widening and invalidate active authorizations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone="accent" label={`Scope v${scope.target_scope_version}`} />
          <span className="text-xs text-[#93a4bc] bl-mono">
            {scope.scope_hash.slice(0, 12)}&hellip;
          </span>
        </div>
      </div>

      <ProjectTabs
        projectId={projectId}
        active="scope"
        projectRole={project.project_role}
        navigate={navigate}
      />

      <section className="bl-card flex flex-col gap-4" aria-labelledby="scope-rules-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="scope-rules-heading" className="text-lg font-semibold text-[#e6edf6]">
              Scope Rules
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Exclude rules always override include rules. Wildcards on public suffixes (such as{" "}
              <code className="bl-mono">*.co.uk</code>) and bare TLDs are rejected.
            </p>
          </div>
          {canWrite ? (
            <button type="button" className="bl-btn bl-btn-secondary" onClick={addRule}>
              Add scope rule
            </button>
          ) : null}
        </div>

        {scopeNotice ? (
          <div
            role="status"
            className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
          >
            {scopeNotice}
          </div>
        ) : null}
        <ErrorBanner error={scopeError} title="Scope update failed" />
        {conflictDetected ? (
          <div className="flex items-center gap-3 rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-3 text-sm text-amber-100">
            <span>Another member updated the scope while you were editing.</span>
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              onClick={() => void loadAll()}
            >
              Reload latest scope
            </button>
          </div>
        ) : null}

        {canWrite ? (
          <div className="flex flex-col gap-3">
            {editableRules.length === 0 ? (
              <p className="text-sm text-[#93a4bc]">
                No scope rules defined (fail-closed: all outbound targets denied).
              </p>
            ) : (
              <div className="flex flex-col gap-3">
                {editableRules.map((row, idx) => (
                  <div
                    key={row.key}
                    className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-lg border border-[#263244] bg-[#0b1016] p-3"
                  >
                    <div className="md:col-span-2 flex flex-col gap-1">
                      <label htmlFor={`rule-type-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                        Effect #{idx + 1}
                      </label>
                      <select
                        id={`rule-type-${row.key}`}
                        className="bl-select"
                        value={row.rule_type}
                        onChange={(e) =>
                          updateRule(row.key, {
                            rule_type: e.target.value as "include" | "exclude",
                          })
                        }
                      >
                        <option value="include">Include</option>
                        <option value="exclude">Exclude</option>
                      </select>
                    </div>
                    <div className="md:col-span-2 flex flex-col gap-1">
                      <label htmlFor={`rule-scheme-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                        Scheme
                      </label>
                      <select
                        id={`rule-scheme-${row.key}`}
                        className="bl-select"
                        value={row.scheme}
                        onChange={(e) =>
                          updateRule(row.key, { scheme: e.target.value as ScopeScheme })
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
                      <label htmlFor={`rule-host-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                        Host / Wildcard / CIDR
                      </label>
                      <input
                        id={`rule-host-${row.key}`}
                        type="text"
                        className="bl-input bl-mono text-sm"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        placeholder="app.example.com"
                        value={row.host_pattern}
                        onChange={(e) => updateRule(row.key, { host_pattern: e.target.value })}
                      />
                    </div>
                    <div className="md:col-span-2 flex flex-col gap-1">
                      <label htmlFor={`rule-ports-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                        Ports (CSV)
                      </label>
                      <input
                        id={`rule-ports-${row.key}`}
                        type="text"
                        className="bl-input bl-mono text-sm"
                        autoCorrect="off"
                        spellCheck={false}
                        placeholder={row.rule_type === "exclude" ? "empty = all" : "443"}
                        value={row.portsText}
                        onChange={(e) => updateRule(row.key, { portsText: e.target.value })}
                      />
                    </div>
                    <div className="md:col-span-2 flex flex-col gap-1">
                      <label htmlFor={`rule-path-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                        Path prefix
                      </label>
                      <input
                        id={`rule-path-${row.key}`}
                        type="text"
                        className="bl-input bl-mono text-sm"
                        autoCorrect="off"
                        spellCheck={false}
                        value={row.path_prefix}
                        onChange={(e) => updateRule(row.key, { path_prefix: e.target.value })}
                      />
                    </div>
                    <div className="md:col-span-1 flex justify-end">
                      <button
                        type="button"
                        className="bl-btn bl-btn-danger"
                        aria-label={`Remove scope rule ${idx + 1}`}
                        onClick={() => removeRule(row.key)}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                className="bl-btn bl-btn-secondary"
                disabled={previewBusy || saveBusy}
                onClick={() => void handlePreviewDiff()}
              >
                {previewBusy ? "Previewing..." : "Preview diff"}
              </button>
              <button
                type="button"
                className="bl-btn bl-btn-primary"
                disabled={previewBusy || saveBusy}
                onClick={() => void handleSaveScopeClick()}
              >
                {saveBusy ? "Saving..." : "Save scope"}
              </button>
            </div>
          </div>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="ro-scope-caption" className="table-wrapper">
            <table className="bl-table">
              <caption id="ro-scope-caption">Active scope rules (read-only)</caption>
              <thead>
                <tr>
                  <th scope="col">Effect</th>
                  <th scope="col">Scheme</th>
                  <th scope="col">Host / CIDR</th>
                  <th scope="col">Ports</th>
                  <th scope="col">Path Prefix</th>
                </tr>
              </thead>
              <tbody>
                {scope.rules.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-sm text-[#93a4bc]">
                      No scope rules configured (all targets denied).
                    </td>
                  </tr>
                ) : (
                  scope.rules.map((r, idx) => (
                    <tr key={r.rule_id || idx}>
                      <th scope="row">
                        <StatusBadge
                          tone={r.rule_type === "include" ? "ok" : "warn"}
                          label={r.rule_type}
                        />
                      </th>
                      <td data-label="Scheme" className="bl-mono text-xs">{r.scheme}</td>
                      <td data-label="Host / CIDR" className="bl-mono text-xs">{r.host_pattern}</td>
                      <td data-label="Ports" className="bl-mono text-xs">
                        {r.ports.length > 0 ? r.ports.join(", ") : "all (exclude)"}
                      </td>
                      <td data-label="Path Prefix" className="bl-mono text-xs">{r.path_prefix}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {diffPreview ? (
          <div
            role="status"
            className={`rounded-lg border p-4 flex flex-col gap-3 text-sm ${
              diffPreview.invalidates_authorizations
                ? "border-red-900 bg-[#2d1419] text-red-100"
                : "border-[#314561] bg-[#0b1016] text-[#e6edf6]"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold">Scope diff preview:</span>
              <StatusBadge
                tone={classTone(diffPreview.classification)}
                label={diffPreview.classification.toUpperCase()}
              />
              <span className="text-xs bl-mono text-[#c7d4e6]">
                v{diffPreview.current_version} &rarr; v{diffPreview.candidate_version}
              </span>
            </div>

            {diffPreview.invalidates_authorizations ? (
              <p className="font-medium text-red-100">
                Warning: This change is classified as{" "}
                <strong>{diffPreview.classification.toUpperCase()}</strong> (ambiguous changes are
                treated as widening). Saving it will invalidate{" "}
                <strong>{diffPreview.affected_active_authorizations}</strong> active authorization(s)
                and close live connections within 5 seconds. Re-approval will be required.
              </p>
            ) : diffPreview.classification === "tightening" ? (
              <p className="text-amber-100">
                This tightening change keeps active authorizations valid (updating their effective
                scope hash) and terminates any live connections no longer permitted within 5 seconds.
              </p>
            ) : (
              <p className="text-[#93a4bc]">No semantic change from the current scope.</p>
            )}

            {diffPreview.reasons.length > 0 ? (
              <ul className="list-disc pl-5 m-0 text-xs flex flex-col gap-1">
                {diffPreview.reasons.map((reason, i) => (
                  <li key={i}>{reason}</li>
                ))}
              </ul>
            ) : null}

            <pre className="m-0 overflow-x-auto rounded border border-[#263244] bg-[#080c11] p-3 text-xs bl-mono text-[#c7d4e6]">
              {JSON.stringify(diffPreview.diff, null, 2)}
            </pre>
          </div>
        ) : null}
      </section>

      <section className="bl-card flex flex-col gap-4" aria-labelledby="lab-targets-summary-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="lab-targets-summary-heading" className="text-lg font-semibold text-[#e6edf6]">
              Active Lab Target Overrides
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Explicitly authorized private/lab CIDR + port overrides managed by Administrators.
              Metadata and BreachLab platform subnets can never be overridden.
            </p>
          </div>
          {isAdmin ? (
            <a
              href="/admin/lab-targets"
              onClick={(e) => {
                e.preventDefault();
                navigate("/admin/lab-targets");
              }}
              className="bl-btn bl-btn-secondary no-underline"
            >
              Manage Lab Targets
            </a>
          ) : null}
        </div>
        <div tabIndex={0} role="region" aria-labelledby="lab-summary-caption" className="table-wrapper">
          <table className="bl-table">
            <caption id="lab-summary-caption">Active lab overrides for this project</caption>
            <thead>
              <tr>
                <th scope="col">Label</th>
                <th scope="col">CIDR</th>
                <th scope="col">Ports</th>
                <th scope="col">Expires</th>
                <th scope="col">Flag</th>
              </tr>
            </thead>
            <tbody>
              {labTargets.length === 0 ? (
                <tr>
                  <td colSpan={5} className="text-sm text-[#93a4bc]">
                    No active lab target overrides.
                  </td>
                </tr>
              ) : (
                labTargets.map((t) => (
                  <tr key={t.target_id}>
                    <th scope="row">{t.label}</th>
                    <td data-label="CIDR" className="bl-mono text-xs">{t.cidr}</td>
                    <td data-label="Ports" className="bl-mono text-xs">{t.ports.join(", ")}</td>
                    <td data-label="Expires" className="text-xs">{formatUtc(t.expires_at)}</td>
                    <td data-label="Flag">
                      <StatusBadge tone="warn" label="LAB_OVERRIDE" />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bl-card flex flex-col gap-4" aria-labelledby="passthrough-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="passthrough-heading" className="text-lg font-semibold text-[#e6edf6]">
              Pass-Through Rules
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Pass-through hosts bypass TLS interception as blind tunnels only: traffic is never
              stored or testable, and blocked IP/metadata/platform rules still apply.
            </p>
          </div>
          {canWrite ? (
            <button type="button" className="bl-btn bl-btn-secondary" onClick={addPtRow}>
              Add pass-through rule
            </button>
          ) : null}
        </div>
        <div className="text-xs text-[#93a4bc] bl-mono">
          Pass-through hash: {passthroughHash ? `${passthroughHash.slice(0, 16)}…` : "—"}
        </div>

        {ptNotice ? (
          <div
            role="status"
            className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
          >
            {ptNotice}
          </div>
        ) : null}
        <ErrorBanner error={ptError} title="Pass-through update failed" />

        {canWrite ? (
          <form onSubmit={handlePassthroughSubmit} className="flex flex-col gap-3">
            {editablePt.length === 0 ? (
              <p className="text-sm text-[#93a4bc]">No pass-through rules configured.</p>
            ) : (
              editablePt.map((row, idx) => (
                <div
                  key={row.key}
                  className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end rounded-lg border border-[#263244] bg-[#0b1016] p-3"
                >
                  <div className="md:col-span-4 flex flex-col gap-1">
                    <label htmlFor={`pt-host-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Host Pattern #{idx + 1}
                    </label>
                    <input
                      id={`pt-host-${row.key}`}
                      type="text"
                      className="bl-input bl-mono text-sm"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      placeholder="pinned.example.com"
                      value={row.host_pattern}
                      onChange={(e) => updatePtRow(row.key, { host_pattern: e.target.value })}
                    />
                  </div>
                  <div className="md:col-span-2 flex flex-col gap-1">
                    <label htmlFor={`pt-ports-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Ports (CSV)
                    </label>
                    <input
                      id={`pt-ports-${row.key}`}
                      type="text"
                      className="bl-input bl-mono text-sm"
                      autoCorrect="off"
                      spellCheck={false}
                      value={row.portsText}
                      onChange={(e) => updatePtRow(row.key, { portsText: e.target.value })}
                    />
                  </div>
                  <div className="md:col-span-5 flex flex-col gap-1">
                    <label htmlFor={`pt-just-${row.key}`} className="text-xs font-semibold text-[#c7d4e6]">
                      Justification
                    </label>
                    <input
                      id={`pt-just-${row.key}`}
                      type="text"
                      className="bl-input text-sm"
                      maxLength={500}
                      placeholder="Certificate-pinned upstream"
                      value={row.justification}
                      onChange={(e) => updatePtRow(row.key, { justification: e.target.value })}
                    />
                  </div>
                  <div className="md:col-span-1 flex justify-end">
                    <button
                      type="button"
                      className="bl-btn bl-btn-danger"
                      aria-label={`Remove pass-through rule ${idx + 1}`}
                      onClick={() => removePtRow(row.key)}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              ))
            )}
            <button
              type="submit"
              className="bl-btn bl-btn-primary self-start"
              disabled={ptBusy}
            >
              {ptBusy ? "Saving..." : "Save pass-through rules"}
            </button>
          </form>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="ro-pt-caption" className="table-wrapper">
            <table className="bl-table">
              <caption id="ro-pt-caption">Pass-through rules (read-only)</caption>
              <thead>
                <tr>
                  <th scope="col">Host Pattern</th>
                  <th scope="col">Ports</th>
                  <th scope="col">Justification</th>
                </tr>
              </thead>
              <tbody>
                {editablePt.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="text-sm text-[#93a4bc]">
                      No pass-through rules configured.
                    </td>
                  </tr>
                ) : (
                  editablePt.map((r) => (
                    <tr key={r.key}>
                      <th scope="row" className="bl-mono text-xs">{r.host_pattern}</th>
                      <td data-label="Ports" className="bl-mono text-xs">{r.portsText}</td>
                      <td data-label="Justification">{r.justification}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={confirmWidenOpen}
        title={
          diffPreview?.classification === "ambiguous"
            ? "Confirm ambiguous scope change?"
            : "Confirm scope widening?"
        }
        description={`This change is classified as ${diffPreview?.classification?.toUpperCase() || "WIDENING"}. Saving will invalidate ${diffPreview?.affected_active_authorizations ?? 0} active authorization(s), require re-approval, and terminate affected live connections within 5 seconds.`}
        confirmLabel="Save and invalidate authorizations"
        error={scopeError}
        busy={saveBusy}
        onConfirm={commitScopeSave}
        onClose={() => setConfirmWidenOpen(false)}
      />

      <ConfirmDialog
        open={ptConfirmOpen}
        title="Update pass-through rules?"
        description="Pass-through rules allow blind TLS tunneling only (no inspection or storage) and still enforce blocked IP/metadata/platform rules. Updating them requires MFA step-up and closes live connections to affected hosts within 5 seconds."
        confirmLabel="Update pass-through rules"
        danger={false}
        error={ptError}
        busy={ptBusy}
        onConfirm={commitPassthrough}
        onClose={() => setPtConfirmOpen(false)}
      />
    </div>
  );
}
