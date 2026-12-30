import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import { formatBytes, formatUtc } from "../lib/format";
import type {
  InterceptItemDetail,
  InterceptItemSummary,
  InterceptPayloadEnvelope,
  InterceptSettings,
  ProjectSummary,
} from "../lib/types";
import { useProjectWs } from "../lib/useProjectWs";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

function decodeB64Utf8(raw: string | undefined): { text: string; isUtf8: boolean } {
  if (!raw) return { text: "", isUtf8: true };
  try {
    const bin = atob(raw);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (bytes.includes(0)) return { text: "", isUtf8: false };
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text: decoded, isUtf8: true };
  } catch {
    return { text: "", isUtf8: false };
  }
}

function encodeUtf8B64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function headersToText(headers: Array<[string, string]> | undefined): string {
  if (!headers) return "";
  return headers.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function textToHeaders(raw: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const idx = line.indexOf(":");
    if (idx <= 0) {
      throw new Error(`Invalid header line "${line}". Use "Name: Value".`);
    }
    out.push([line.slice(0, idx).trim(), line.slice(idx + 1).trim()]);
  }
  return out;
}

export function InterceptPage({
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
  const [settings, setSettings] = useState<InterceptSettings | null>(null);
  const [items, setItems] = useState<InterceptItemSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("held");
  const [selected, setSelected] = useState<InterceptItemDetail | null>(null);

  // Settings form state
  const [reqToggle, setReqToggle] = useState(false);
  const [respToggle, setRespToggle] = useState(false);
  const [wsToggle, setWsToggle] = useState(false);
  const [softCap, setSoftCap] = useState("100");
  const [hardCap, setHardCap] = useState("500");
  const [holdTimeout, setHoldTimeout] = useState("120");

  // Editable payload state (plain text only)
  const [editMethod, setEditMethod] = useState("GET");
  const [editScheme, setEditScheme] = useState("https");
  const [editHost, setEditHost] = useState("");
  const [editPort, setEditPort] = useState("443");
  const [editPath, setEditPath] = useState("/");
  const [editStatusCode, setEditStatusCode] = useState("200");
  const [editReason, setEditReason] = useState("OK");
  const [editHeaders, setEditHeaders] = useState("");
  const [editBody, setEditBody] = useState("");
  const [bodyEditable, setBodyEditable] = useState(true);
  const [wasEdited, setWasEdited] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [queueFullAlert, setQueueFullAlert] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dropAllOpen, setDropAllOpen] = useState(false);

  const canWrite =
    !isAuditor &&
    (isAdmin || project?.project_role === "project_owner" || project?.project_role === "tester");

  const hydrateEditor = (detail: InterceptItemDetail) => {
    setSelected(detail);
    setWasEdited(false);
    const p = detail.payload;
    if (!p) {
      setBodyEditable(false);
      setEditHeaders("");
      setEditBody("");
      return;
    }
    if (detail.item_kind === "http_request") {
      setEditMethod(p.method || detail.method || "GET");
      setEditScheme(p.scheme || detail.scheme || "https");
      setEditHost(p.host || detail.target_host);
      setEditPort(String(p.port ?? detail.target_port));
      setEditPath(p.path || "/");
      setEditHeaders(headersToText(p.headers));
      const dec = decodeB64Utf8(p.body_b64);
      setBodyEditable(dec.isUtf8);
      setEditBody(dec.isUtf8 ? dec.text : p.body_b64 || "");
    } else if (detail.item_kind === "http_response") {
      setEditStatusCode(String(p.status_code ?? 200));
      setEditReason(p.reason || "OK");
      setEditHeaders(headersToText(p.headers));
      const dec = decodeB64Utf8(p.body_b64);
      setBodyEditable(dec.isUtf8);
      setEditBody(dec.isUtf8 ? dec.text : p.body_b64 || "");
    } else {
      const dec = decodeB64Utf8(p.payload_b64);
      setBodyEditable(dec.isUtf8 && (p.opcode || "text") === "text");
      setEditBody(dec.isUtf8 ? dec.text : p.payload_b64 || "");
    }
  };

  const loadQueue = useCallback(
    async (filterValue = statusFilter) => {
      const q = await apiRequest<{ items: InterceptItemSummary[] }>(
        `/api/v1/projects/${projectId}/intercept/items?status=${encodeURIComponent(filterValue)}&limit=200`,
      );
      setItems(q.items);
    },
    [projectId, statusFilter],
  );

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      const allowed =
        !isAuditor &&
        (isAdmin || p.project_role === "project_owner" || p.project_role === "tester");
      if (!allowed) {
        // Trigger server-side 403 transparently so UI reflects the real API contract.
        await apiRequest(`/api/v1/projects/${projectId}/intercept/settings`);
        return;
      }
      const [cfg, q] = await Promise.all([
        apiRequest<InterceptSettings>(`/api/v1/projects/${projectId}/intercept/settings`),
        apiRequest<{ items: InterceptItemSummary[] }>(
          `/api/v1/projects/${projectId}/intercept/items?status=${encodeURIComponent(statusFilter)}&limit=200`,
        ),
      ]);
      setSettings(cfg);
      setReqToggle(cfg.intercept_http_requests);
      setRespToggle(cfg.intercept_http_responses);
      setWsToggle(cfg.intercept_ws_messages);
      setSoftCap(String(cfg.queue_soft_cap));
      setHardCap(String(cfg.queue_hard_cap));
      setHoldTimeout(String(cfg.hold_timeout_seconds));
      setItems(q.items);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [isAdmin, isAuditor, projectId, statusFilter]);

  useEffect(() => {
    setSelected(null);
    void loadAll();
  }, [loadAll]);

  useProjectWs(
    projectId,
    (ev) => {
      if (
        ev.type === "intercept.item_held" ||
        ev.type === "intercept.item_resolved"
      ) {
        void loadQueue().catch(() => undefined);
      } else if (ev.type === "intercept.queue_full") {
        setQueueFullAlert(
          "Intercept queue reached capacity. New intercepted items were dropped fail-closed (503).",
        );
      } else if (ev.type === "intercept.settings_updated") {
        void loadAll();
      }
    },
    canWrite,
  );

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const updated = await apiRequest<InterceptSettings>(
        `/api/v1/projects/${projectId}/intercept/settings`,
        {
          method: "PUT",
          body: {
            intercept_http_requests: reqToggle,
            intercept_http_responses: respToggle,
            intercept_ws_messages: wsToggle,
            queue_soft_cap: Number(softCap),
            queue_hard_cap: Number(hardCap),
            hold_timeout_seconds: Number(holdTimeout),
          },
        },
      );
      setSettings(updated);
      setNotice("Intercept settings saved.");
      await loadQueue();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleInspect = async (itemId: string) => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const detail = await apiRequest<InterceptItemDetail>(
        `/api/v1/projects/${projectId}/intercept/items/${itemId}`,
      );
      hydrateEditor(detail);
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const buildEditedPayload = (): InterceptPayloadEnvelope | null => {
    if (!selected || !selected.payload || !wasEdited) return null;
    const orig = selected.payload;
    if (selected.item_kind === "http_request") {
      return {
        v: 1,
        kind: "http_request",
        method: editMethod.trim().toUpperCase(),
        scheme: editScheme.trim().toLowerCase(),
        host: editHost.trim(),
        port: Number(editPort),
        path: editPath,
        headers: textToHeaders(editHeaders),
        body_b64: bodyEditable ? encodeUtf8B64(editBody) : orig.body_b64 || "",
        truncated: Boolean(orig.truncated),
      };
    }
    if (selected.item_kind === "http_response") {
      return {
        v: 1,
        kind: "http_response",
        status_code: Number(editStatusCode),
        reason: editReason,
        headers: textToHeaders(editHeaders),
        body_b64: bodyEditable ? encodeUtf8B64(editBody) : orig.body_b64 || "",
        truncated: Boolean(orig.truncated),
      };
    }
    return {
      v: 1,
      kind: selected.item_kind,
      opcode: orig.opcode || "text",
      payload_b64: bodyEditable ? encodeUtf8B64(editBody) : orig.payload_b64 || "",
    };
  };

  const handleForward = async () => {
    if (!selected) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const payload = buildEditedPayload();
      await apiRequest(`/api/v1/projects/${projectId}/intercept/items/${selected.item_id}/forward`, {
        method: "POST",
        body: payload ? { payload } : {},
      });
      setNotice("Item forwarded.");
      setSelected(null);
      await loadQueue();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleDrop = async (itemId: string) => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/intercept/items/${itemId}/drop`, {
        method: "POST",
      });
      setNotice("Item dropped (fail-closed).");
      if (selected?.item_id === itemId) setSelected(null);
      await loadQueue();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleDropAll = async () => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ dropped_count?: number }>(
        `/api/v1/projects/${projectId}/intercept/drop-all`,
        { method: "POST" },
      );
      setDropAllOpen(false);
      setSelected(null);
      setNotice(`Dropped ${res.dropped_count ?? 0} held item(s).`);
      await loadQueue();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleFilterSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    try {
      await loadQueue(statusFilter);
    } catch (err) {
      setActionError(err);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading intercept queue...
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
            Intercept Queue
          </h1>
          {project ? <StatusBadge tone="neutral" label={project.slug} /> : null}
        </div>
        <ProjectTabs
          projectId={projectId}
          active="intercept"
          projectRole={project?.project_role}
          navigate={navigate}
        />
      </div>

      <ErrorBanner error={error} title="Intercept access unavailable" />
      <ErrorBanner error={actionError} />
      {queueFullAlert ? (
        <div
          role="alert"
          className="rounded-lg border border-red-800 bg-[#2d1419] px-4 py-3 text-sm text-red-100"
        >
          {queueFullAlert}
        </div>
      ) : null}
      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}

      {!error && settings ? (
        <>
          <section className="bl-card flex flex-col gap-4" aria-labelledby="ic-settings-heading">
            <h2 id="ic-settings-heading" className="text-lg font-semibold text-[#e6edf6]">
              Intercept Controls
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Held items expire fail-closed (<strong>DROP</strong>, never auto-forward). Edits are
              re-validated by <code className="bl-mono">egress_guard</code> before forwarding.
            </p>
            <form onSubmit={handleSaveSettings} className="flex flex-col gap-4">
              <fieldset className="flex flex-wrap gap-5 border border-[#263244] rounded-lg p-3">
                <legend className="px-2 text-xs font-semibold text-[#c7d4e6]">
                  Intercept toggles
                </legend>
                <label className="flex items-center gap-2 text-sm text-[#e6edf6]">
                  <input
                    type="checkbox"
                    checked={reqToggle}
                    onChange={(e) => setReqToggle(e.target.checked)}
                  />
                  HTTP requests
                </label>
                <label className="flex items-center gap-2 text-sm text-[#e6edf6]">
                  <input
                    type="checkbox"
                    checked={respToggle}
                    onChange={(e) => setRespToggle(e.target.checked)}
                  />
                  HTTP responses
                </label>
                <label className="flex items-center gap-2 text-sm text-[#e6edf6]">
                  <input
                    type="checkbox"
                    checked={wsToggle}
                    onChange={(e) => setWsToggle(e.target.checked)}
                  />
                  WebSocket messages
                </label>
              </fieldset>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="flex flex-col gap-1">
                  <label htmlFor="ic-soft-cap" className="text-xs font-medium text-[#c7d4e6]">
                    Soft queue cap (1–500)
                  </label>
                  <input
                    id="ic-soft-cap"
                    type="number"
                    min={1}
                    max={500}
                    className="bl-input"
                    value={softCap}
                    onChange={(e) => setSoftCap(e.target.value)}
                    required
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="ic-hard-cap" className="text-xs font-medium text-[#c7d4e6]">
                    Hard queue cap (1–500)
                  </label>
                  <input
                    id="ic-hard-cap"
                    type="number"
                    min={1}
                    max={500}
                    className="bl-input"
                    value={hardCap}
                    onChange={(e) => setHardCap(e.target.value)}
                    required
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="ic-hold-timeout" className="text-xs font-medium text-[#c7d4e6]">
                    Hold timeout seconds (10–300)
                  </label>
                  <input
                    id="ic-hold-timeout"
                    type="number"
                    min={10}
                    max={300}
                    className="bl-input"
                    value={holdTimeout}
                    onChange={(e) => setHoldTimeout(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="submit" className="bl-btn bl-btn-primary" disabled={busy}>
                  Save settings
                </button>
                <button
                  type="button"
                  className="bl-btn bl-btn-danger"
                  disabled={busy}
                  onClick={() => setDropAllOpen(true)}
                >
                  Drop all held
                </button>
              </div>
            </form>
          </section>

          <section className="flex flex-col gap-3" aria-labelledby="ic-queue-heading">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 id="ic-queue-heading" className="text-lg font-semibold text-[#e6edf6]">
                Queue ({items.length})
              </h2>
              <form onSubmit={handleFilterSubmit} className="flex flex-wrap items-center gap-2">
                <label htmlFor="ic-status-filter" className="text-xs font-medium text-[#c7d4e6]">
                  Status
                </label>
                <select
                  id="ic-status-filter"
                  className="bl-input"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="held">Held</option>
                  <option value="all">All</option>
                  <option value="forwarded">Forwarded</option>
                  <option value="dropped">Dropped</option>
                  <option value="expired_dropped">Expired (dropped)</option>
                  <option value="kill_switch_dropped">Stop-All (dropped)</option>
                </select>
                <button type="submit" className="bl-btn bl-btn-secondary">
                  Refresh
                </button>
              </form>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="ic-table-caption"
              className="table-wrapper"
            >
              <table className="bl-table">
                <caption id="ic-table-caption">Intercepted items (plain-text previews)</caption>
                <thead>
                  <tr>
                    <th scope="col">Kind</th>
                    <th scope="col">Target</th>
                    <th scope="col">Status</th>
                    <th scope="col">Size</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="text-sm text-[#93a4bc]">
                        No items match this status filter.
                      </td>
                    </tr>
                  ) : (
                    items.map((it) => (
                      <tr key={it.item_id}>
                        <th scope="row" className="text-xs bl-mono">
                          {it.item_kind}
                        </th>
                        <td data-label="Target" className="text-xs">
                          <div className="bl-mono break-all text-[#e6edf6]">
                            {it.method ? `${it.method} ` : ""}
                            {it.url_redacted}
                          </div>
                          {it.lab_override ? (
                            <span className="mt-1 inline-block">
                              <StatusBadge tone="warn" label="LAB_OVERRIDE" />
                            </span>
                          ) : null}
                        </td>
                        <td data-label="Status">
                          <StatusBadge
                            tone={
                              it.status === "held"
                                ? "accent"
                                : it.status === "forwarded"
                                  ? "ok"
                                  : "danger"
                            }
                            label={it.status}
                          />
                        </td>
                        <td data-label="Size" className="text-xs text-[#c7d4e6]">
                          {formatBytes(it.payload_size_bytes)}
                        </td>
                        <td data-label="Expires" className="text-xs text-[#c7d4e6]">
                          {formatUtc(it.expires_at)}
                        </td>
                        <td data-label="Actions">
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              className="bl-btn bl-btn-secondary"
                              onClick={() => void handleInspect(it.item_id)}
                            >
                              Inspect
                            </button>
                            {it.status === "held" ? (
                              <button
                                type="button"
                                className="bl-btn bl-btn-danger"
                                disabled={busy}
                                onClick={() => void handleDrop(it.item_id)}
                              >
                                Drop
                              </button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {selected ? (
            <section className="bl-card flex flex-col gap-4" aria-labelledby="ic-detail-heading">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="ic-detail-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Inspect Item <span className="bl-mono text-sm">{selected.item_id.slice(0, 8)}</span>
                </h2>
                <button
                  type="button"
                  className="bl-btn bl-btn-secondary"
                  onClick={() => setSelected(null)}
                >
                  Close
                </button>
              </div>
              <p className="text-xs text-[#93a4bc]">
                Rendered strictly as plain text — never executed or rendered as HTML.
              </p>

              {selected.item_kind === "http_request" ? (
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <div className="flex flex-col gap-1">
                    <label htmlFor="ic-edit-method" className="text-xs text-[#c7d4e6]">
                      Method
                    </label>
                    <input
                      id="ic-edit-method"
                      className="bl-input bl-mono"
                      value={editMethod}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditMethod(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <label htmlFor="ic-edit-scheme" className="text-xs text-[#c7d4e6]">
                      Scheme
                    </label>
                    <input
                      id="ic-edit-scheme"
                      className="bl-input bl-mono"
                      value={editScheme}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditScheme(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                  <div className="flex flex-col gap-1 sm:col-span-1">
                    <label htmlFor="ic-edit-host" className="text-xs text-[#c7d4e6]">
                      Host
                    </label>
                    <input
                      id="ic-edit-host"
                      className="bl-input bl-mono"
                      value={editHost}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditHost(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <label htmlFor="ic-edit-port" className="text-xs text-[#c7d4e6]">
                      Port
                    </label>
                    <input
                      id="ic-edit-port"
                      type="number"
                      className="bl-input bl-mono"
                      value={editPort}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditPort(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                  <div className="flex flex-col gap-1 sm:col-span-4">
                    <label htmlFor="ic-edit-path" className="text-xs text-[#c7d4e6]">
                      Path &amp; query
                    </label>
                    <input
                      id="ic-edit-path"
                      className="bl-input bl-mono"
                      value={editPath}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditPath(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                </div>
              ) : selected.item_kind === "http_response" ? (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="flex flex-col gap-1">
                    <label htmlFor="ic-edit-status" className="text-xs text-[#c7d4e6]">
                      Status code
                    </label>
                    <input
                      id="ic-edit-status"
                      type="number"
                      className="bl-input bl-mono"
                      value={editStatusCode}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditStatusCode(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                  <div className="flex flex-col gap-1 sm:col-span-2">
                    <label htmlFor="ic-edit-reason" className="text-xs text-[#c7d4e6]">
                      Reason phrase
                    </label>
                    <input
                      id="ic-edit-reason"
                      className="bl-input bl-mono"
                      value={editReason}
                      disabled={selected.status !== "held"}
                      onChange={(e) => {
                        setEditReason(e.target.value);
                        setWasEdited(true);
                      }}
                    />
                  </div>
                </div>
              ) : null}

              {selected.item_kind === "http_request" || selected.item_kind === "http_response" ? (
                <div className="flex flex-col gap-1">
                  <label htmlFor="ic-edit-headers" className="text-xs text-[#c7d4e6]">
                    Headers (one <code className="bl-mono">Name: Value</code> per line)
                  </label>
                  <textarea
                    id="ic-edit-headers"
                    className="bl-textarea bl-mono text-xs"
                    rows={6}
                    value={editHeaders}
                    disabled={selected.status !== "held"}
                    onChange={(e) => {
                      setEditHeaders(e.target.value);
                      setWasEdited(true);
                    }}
                  />
                </div>
              ) : null}

              <div className="flex flex-col gap-1">
                <label htmlFor="ic-edit-body" className="text-xs text-[#c7d4e6]">
                  {bodyEditable
                    ? "Body / frame payload (plain text)"
                    : "Binary payload (base64, read-only)"}
                </label>
                <textarea
                  id="ic-edit-body"
                  className="bl-textarea bl-mono text-xs"
                  rows={8}
                  value={editBody}
                  readOnly={!bodyEditable || selected.status !== "held"}
                  onChange={(e) => {
                    setEditBody(e.target.value);
                    setWasEdited(true);
                  }}
                />
              </div>

              {selected.status === "held" ? (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    className="bl-btn bl-btn-primary"
                    disabled={busy}
                    onClick={() => void handleForward()}
                  >
                    {wasEdited ? "Forward edited" : "Forward"}
                  </button>
                  <button
                    type="button"
                    className="bl-btn bl-btn-danger"
                    disabled={busy}
                    onClick={() => void handleDrop(selected.item_id)}
                  >
                    Drop
                  </button>
                </div>
              ) : null}
            </section>
          ) : null}
        </>
      ) : null}

      <ConfirmDialog
        open={dropAllOpen}
        title="Drop all held intercept items?"
        description="Every currently held request, response, and WebSocket message in this project will be dropped immediately (fail-closed)."
        confirmLabel="Drop all"
        danger
        busy={busy}
        onConfirm={handleDropAll}
        onClose={() => setDropAllOpen(false)}
      />
    </div>
  );
}
