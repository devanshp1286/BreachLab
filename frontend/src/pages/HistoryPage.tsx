import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import { formatBytes, formatUtc } from "../lib/format";
import type {
  HistoryDeleteResponse,
  HistoryItemDetail,
  HistoryItemSummary,
  HistoryRevealResponse,
  HistorySearchResponse,
  HistoryStorageStatus,
  ProjectSummary,
} from "../lib/types";
import { useProjectWs } from "../lib/useProjectWs";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

interface RevealedState {
  key: string; // "request" | "response" | `ws:${messageId}`
  data: HistoryRevealResponse;
  secondsLeft: number;
}

export function HistoryPage({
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
  const [storage, setStorage] = useState<HistoryStorageStatus | null>(null);
  const [items, setItems] = useState<HistoryItemSummary[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [selected, setSelected] = useState<HistoryItemDetail | null>(null);
  const [revealed, setRevealed] = useState<RevealedState | null>(null);
  const revealHideTimerRef = useRef<number | null>(null);

  // Filters (applied on explicit Search submit — never auto-submitted on typing)
  const [q, setQ] = useState("");
  const [host, setHost] = useState("");
  const [method, setMethod] = useState("");
  const [protocol, setProtocol] = useState("");
  const [statusMin, setStatusMin] = useState("");
  const [statusMax, setStatusMax] = useState("");
  const [mimeType, setMimeType] = useState("");
  const [tag, setTag] = useState("");
  const [hasWs, setHasWs] = useState(false);
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const [labOnly, setLabOnly] = useState(false);

  // Item edit state
  const [editNotes, setEditNotes] = useState("");
  const [editTags, setEditTags] = useState("");

  // Delete dialogs
  const [deleteTarget, setDeleteTarget] = useState<HistoryItemDetail | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkConfirmCount, setBulkConfirmCount] = useState("");
  const [bulkReason, setBulkReason] = useState("cleanup");
  const [bulkIncludeProtected, setBulkIncludeProtected] = useState(false);
  const bulkDialogRef = useRef<HTMLDialogElement | null>(null);

  useEffect(() => {
    const dlg = bulkDialogRef.current;
    if (!dlg) return;
    if (bulkOpen) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
      dlg.returnValue = "";
    }
  }, [bulkOpen]);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isOwnerOrAdmin = isAdmin || project?.project_role === "project_owner";
  const canMutateOrReveal =
    !isAuditor &&
    (isAdmin || project?.project_role === "project_owner" || project?.project_role === "tester");

  const clearRevealed = useCallback(() => {
    if (revealHideTimerRef.current !== null) {
      window.clearTimeout(revealHideTimerRef.current);
      revealHideTimerRef.current = null;
    }
    setRevealed(null);
  }, []);

  useEffect(() => {
    return () => {
      if (revealHideTimerRef.current !== null) {
        window.clearTimeout(revealHideTimerRef.current);
      }
    };
  }, []);

  // Countdown tick while revealed plaintext is visible; hard-clears at 0 (60 s max).
  const isRevealed = revealed !== null;
  useEffect(() => {
    if (!isRevealed) return;
    const intervalId = window.setInterval(() => {
      setRevealed((prev) => {
        if (!prev) return null;
        if (prev.secondsLeft <= 1) return null;
        return { ...prev, secondsLeft: prev.secondsLeft - 1 };
      });
    }, 1000);
    return () => window.clearInterval(intervalId);
  }, [isRevealed]);

  const buildQueryString = useCallback(
    (cursor?: string | null): string => {
      const sp = new URLSearchParams();
      sp.set("limit", "50");
      if (q.trim()) sp.set("q", q.trim());
      if (host.trim()) sp.set("host", host.trim());
      if (method.trim()) sp.set("method", method.trim());
      if (protocol.trim()) sp.set("protocol", protocol.trim());
      if (statusMin.trim()) sp.set("status_min", statusMin.trim());
      if (statusMax.trim()) sp.set("status_max", statusMax.trim());
      if (mimeType.trim()) sp.set("mime_type", mimeType.trim());
      if (tag.trim()) sp.append("tag", tag.trim());
      if (hasWs) sp.set("has_ws", "true");
      if (pinnedOnly) sp.set("pinned", "true");
      if (labOnly) sp.set("lab_override", "true");
      if (cursor) sp.set("cursor", cursor);
      return sp.toString();
    },
    [hasWs, host, labOnly, method, mimeType, pinnedOnly, protocol, q, statusMax, statusMin, tag],
  );

  const loadStorage = useCallback(async () => {
    const st = await apiRequest<HistoryStorageStatus>(
      `/api/v1/projects/${projectId}/history/storage`,
    );
    setStorage(st);
  }, [projectId]);

  const runSearch = useCallback(
    async (opts?: { append?: boolean; cursor?: string | null; overrideQs?: string }) => {
      const qs = opts?.overrideQs ?? buildQueryString(opts?.cursor);
      const res = await apiRequest<HistorySearchResponse>(
        `/api/v1/projects/${projectId}/history?${qs}`,
      );
      setItems((prev) => (opts?.append ? [...prev, ...res.items] : res.items));
      setNextCursor(res.next_cursor);
      setHasMore(res.has_more);
    },
    [buildQueryString, projectId],
  );

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    clearRevealed();
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      if (isAuditor) {
        await apiRequest(`/api/v1/projects/${projectId}/history?limit=1`);
        return;
      }
      const [st, res] = await Promise.all([
        apiRequest<HistoryStorageStatus>(`/api/v1/projects/${projectId}/history/storage`),
        apiRequest<HistorySearchResponse>(`/api/v1/projects/${projectId}/history?limit=50`),
      ]);
      setStorage(st);
      setItems(res.items);
      setNextCursor(res.next_cursor);
      setHasMore(res.has_more);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [clearRevealed, isAuditor, projectId]);

  useEffect(() => {
    setSelected(null);
    void loadAll();
  }, [loadAll]);

  useProjectWs(
    projectId,
    (ev) => {
      if (
        ev.type === "history.capacity_warning" ||
        ev.type === "history.capacity_blocked" ||
        ev.type === "history.capacity_resumed" ||
        ev.type === "history.items_deleted"
      ) {
        void loadStorage().catch(() => undefined);
      }
    },
    !isAuditor,
  );

  const handleSearchSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      await runSearch({ append: false, cursor: null });
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleResetFilters = async () => {
    setQ("");
    setHost("");
    setMethod("");
    setProtocol("");
    setStatusMin("");
    setStatusMax("");
    setMimeType("");
    setTag("");
    setHasWs(false);
    setPinnedOnly(false);
    setLabOnly(false);
    setActionError(null);
    try {
      await runSearch({ append: false, overrideQs: "limit=50" });
    } catch (err) {
      setActionError(err);
    }
  };

  const handleInspect = async (historyId: string) => {
    setActionError(null);
    setNotice(null);
    clearRevealed();
    setBusy(true);
    try {
      const detail = await apiRequest<HistoryItemDetail>(
        `/api/v1/projects/${projectId}/history/${historyId}`,
      );
      setSelected(detail);
      setEditNotes(detail.notes_redacted || "");
      setEditTags((detail.tags || []).join(", "));
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleReveal = async (
    part: "request" | "response" | "ws_message",
    wsMessageId?: string,
  ) => {
    if (!selected) return;
    setActionError(null);
    setNotice(null);
    clearRevealed();
    setBusy(true);
    try {
      const body: Record<string, string> = { part };
      if (wsMessageId) body.ws_message_id = wsMessageId;
      const res = await apiRequest<HistoryRevealResponse>(
        `/api/v1/projects/${projectId}/history/${selected.history_id}/reveal`,
        { method: "POST", body },
      );
      const ttlSeconds = Math.max(1, Math.min(60, res.remask_after_seconds || 60));
      const key = part === "ws_message" && wsMessageId ? `ws:${wsMessageId}` : part;
      setRevealed({ key, data: res, secondsLeft: ttlSeconds });
      revealHideTimerRef.current = window.setTimeout(() => {
        revealHideTimerRef.current = null;
        setRevealed(null);
      }, ttlSeconds * 1000);
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveMeta = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const parsedTags = editTags
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      const updated = await apiRequest<HistoryItemDetail>(
        `/api/v1/projects/${projectId}/history/${selected.history_id}`,
        {
          method: "PATCH",
          body: { notes: editNotes, tags: parsedTags },
        },
      );
      setSelected(updated);
      setEditNotes(updated.notes_redacted);
      setEditTags(updated.tags.join(", "));
      setNotice("History item notes and tags updated.");
      await runSearch({ append: false, cursor: null });
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePin = async () => {
    if (!selected) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const updated = await apiRequest<HistoryItemDetail>(
        `/api/v1/projects/${projectId}/history/${selected.history_id}`,
        { method: "PATCH", body: { pinned: !selected.pinned } },
      );
      setSelected(updated);
      setNotice(updated.pinned ? "Item pinned (protected from FIFO)." : "Item unpinned.");
      await runSearch({ append: false, cursor: null });
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSingle = async () => {
    if (!deleteTarget) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiRequest<HistoryDeleteResponse>(
        `/api/v1/projects/${projectId}/history/${deleteTarget.history_id}?reason=ui_delete`,
        { method: "DELETE" },
      );
      setDeleteTarget(null);
      if (selected?.history_id === deleteTarget.history_id) {
        clearRevealed();
        setSelected(null);
      }
      setNotice(`Deleted ${res.deleted_history_count} history item(s).`);
      await Promise.all([runSearch({ append: false, cursor: null }), loadStorage()]);
    } catch (err) {
      setDeleteTarget(null);
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleBulkDelete = async () => {
    const countNum = Number(bulkConfirmCount);
    if (!Number.isInteger(countNum) || countNum < 0) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        confirm_count: countNum,
        reason: bulkReason.trim() || "bulk_delete",
        include_protected: bulkIncludeProtected,
      };
      if (q.trim()) body.q = q.trim();
      if (host.trim()) body.host = host.trim();
      if (method.trim()) body.method = method.trim();
      if (protocol.trim()) body.protocol = protocol.trim();
      if (statusMin.trim()) body.status_min = Number(statusMin);
      if (statusMax.trim()) body.status_max = Number(statusMax);
      if (mimeType.trim()) body.mime_type = mimeType.trim();
      if (tag.trim()) body.tags = [tag.trim()];
      if (hasWs) body.has_ws = true;
      if (pinnedOnly) body.pinned = true;
      if (labOnly) body.lab_override = true;

      const res = await apiRequest<HistoryDeleteResponse>(
        `/api/v1/projects/${projectId}/history/bulk-delete`,
        { method: "POST", body },
      );
      setBulkOpen(false);
      clearRevealed();
      setSelected(null);
      setNotice(`Bulk deleted ${res.deleted_history_count} history item(s).`);
      await Promise.all([runSearch({ append: false, cursor: null }), loadStorage()]);
    } catch (err) {
      setBulkOpen(false);
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading proxy history...
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
            Proxy History
          </h1>
          {project ? (
            <div className="flex items-center gap-2">
              <StatusBadge tone="neutral" label={project.slug} />
              {storage?.legal_hold ? (
                <StatusBadge tone="warn" label="Legal Hold Active" />
              ) : null}
            </div>
          ) : null}
        </div>
        <ProjectTabs
          projectId={projectId}
          active="history"
          projectRole={project?.project_role}
          navigate={navigate}
        />
      </div>

      <ErrorBanner error={error} title="Proxy history unavailable" />
      <ErrorBanner error={actionError} />
      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}

      {!error && storage ? (
        <>
          {storage.capacity_blocked ? (
            <div
              role="alert"
              className="rounded-lg border border-red-700 bg-[#3a1218] px-4 py-3 text-sm text-red-50"
            >
              <strong>HISTORY_CAPACITY_FULL (100%):</strong> New in-scope proxy traffic is blocked
              until space is freed by unpinning or deleting history items. Pass-through hosts are
              not stored and continue unaffected.
            </div>
          ) : storage.max_pct >= 95 ? (
            <div
              role="alert"
              className="rounded-lg border border-amber-700 bg-[#2a210c] px-4 py-3 text-sm text-amber-100"
            >
              <strong>Storage at {storage.max_pct}%:</strong> FIFO auto-deletion removes the oldest
              unpinned, non-Organizer items
              {storage.legal_hold ? " (currently PAUSED by legal hold)." : "."}
            </div>
          ) : storage.max_pct >= 80 ? (
            <div
              role="status"
              className="rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-3 text-sm text-amber-100"
            >
              <strong>Storage warning ({storage.max_pct}%):</strong> Approaching project history
              capacity limit.
            </div>
          ) : null}

          <section className="bl-card flex flex-col gap-3" aria-labelledby="hist-cap-heading">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="hist-cap-heading" className="text-sm font-semibold text-[#e6edf6]">
                Encrypted History Capacity ({storage.retention_days}d retention)
              </h2>
              <span className="text-xs text-[#93a4bc] bl-mono">
                {storage.history_item_count} / {storage.max_history_items} items ·{" "}
                {formatBytes(storage.total_encrypted_bytes)} /{" "}
                {formatBytes(storage.max_history_bytes)}
              </span>
            </div>
            <progress
              className="w-full h-2.5 accent-sky-400"
              max={100}
              value={Math.min(100, storage.max_pct)}
              aria-label="History storage usage percentage"
            />
          </section>

          <search className="bl-card">
            <form onSubmit={handleSearchSubmit} className="flex flex-col gap-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="flex flex-col gap-1 lg:col-span-2">
                  <label htmlFor="hist-q" className="text-xs font-medium text-[#c7d4e6]">
                    Search (redacted text only)
                  </label>
                  <input
                    id="hist-q"
                    type="search"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="bl-input"
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-host" className="text-xs font-medium text-[#c7d4e6]">
                    Host
                  </label>
                  <input
                    id="hist-host"
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="bl-input bl-mono"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-method" className="text-xs font-medium text-[#c7d4e6]">
                    Method
                  </label>
                  <input
                    id="hist-method"
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="bl-input bl-mono"
                    value={method}
                    onChange={(e) => setMethod(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-proto" className="text-xs font-medium text-[#c7d4e6]">
                    Protocol
                  </label>
                  <select
                    id="hist-proto"
                    className="bl-input"
                    value={protocol}
                    onChange={(e) => setProtocol(e.target.value)}
                  >
                    <option value="">Any</option>
                    <option value="http/1.1">http/1.1</option>
                    <option value="h2">h2</option>
                    <option value="ws">ws</option>
                    <option value="wss">wss</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-smin" className="text-xs font-medium text-[#c7d4e6]">
                    Status min
                  </label>
                  <input
                    id="hist-smin"
                    type="number"
                    min={100}
                    max={599}
                    className="bl-input"
                    value={statusMin}
                    onChange={(e) => setStatusMin(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-smax" className="text-xs font-medium text-[#c7d4e6]">
                    Status max
                  </label>
                  <input
                    id="hist-smax"
                    type="number"
                    min={100}
                    max={599}
                    className="bl-input"
                    value={statusMax}
                    onChange={(e) => setStatusMax(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-mime" className="text-xs font-medium text-[#c7d4e6]">
                    MIME prefix
                  </label>
                  <input
                    id="hist-mime"
                    type="text"
                    className="bl-input bl-mono"
                    value={mimeType}
                    onChange={(e) => setMimeType(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="hist-tag" className="text-xs font-medium text-[#c7d4e6]">
                    Tag
                  </label>
                  <input
                    id="hist-tag"
                    type="text"
                    className="bl-input"
                    value={tag}
                    onChange={(e) => setTag(e.target.value)}
                  />
                </div>
                <div className="flex flex-wrap items-center gap-4 lg:col-span-3 pt-4">
                  <label className="flex items-center gap-2 text-xs text-[#e6edf6]">
                    <input
                      type="checkbox"
                      checked={hasWs}
                      onChange={(e) => setHasWs(e.target.checked)}
                    />
                    Has WebSocket
                  </label>
                  <label className="flex items-center gap-2 text-xs text-[#e6edf6]">
                    <input
                      type="checkbox"
                      checked={pinnedOnly}
                      onChange={(e) => setPinnedOnly(e.target.checked)}
                    />
                    Pinned only
                  </label>
                  <label className="flex items-center gap-2 text-xs text-[#e6edf6]">
                    <input
                      type="checkbox"
                      checked={labOnly}
                      onChange={(e) => setLabOnly(e.target.checked)}
                    />
                    LAB_OVERRIDE only
                  </label>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex gap-2">
                  <button type="submit" className="bl-btn bl-btn-primary" disabled={busy}>
                    Search
                  </button>
                  <button
                    type="button"
                    className="bl-btn bl-btn-secondary"
                    disabled={busy}
                    onClick={() => void handleResetFilters()}
                  >
                    Reset
                  </button>
                </div>
                {isOwnerOrAdmin ? (
                  <button
                    type="button"
                    className="bl-btn bl-btn-danger"
                    disabled={busy}
                    onClick={() => {
                      setBulkConfirmCount(String(items.length));
                      setBulkIncludeProtected(false);
                      setBulkReason("bulk_cleanup");
                      setBulkOpen(true);
                    }}
                  >
                    Bulk delete filtered
                  </button>
                ) : null}
              </div>
            </form>
          </search>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="hist-table-caption"
            className="table-wrapper"
          >
            <table className="bl-table">
              <caption id="hist-table-caption">
                Captured in-scope proxy exchanges (redacted by default, plain text only)
              </caption>
              <thead>
                <tr>
                  <th scope="col">Method</th>
                  <th scope="col">URL</th>
                  <th scope="col">Status</th>
                  <th scope="col">MIME</th>
                  <th scope="col">Sizes</th>
                  <th scope="col">Captured</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="text-sm text-[#93a4bc]">
                      No proxy history records matched your filters.
                    </td>
                  </tr>
                ) : (
                  items.map((it) => (
                    <tr key={it.history_id}>
                      <th scope="row" className="bl-mono text-xs whitespace-nowrap">
                        {it.method}
                      </th>
                      <td data-label="URL" className="text-xs">
                        <div className="bl-mono break-all text-[#e6edf6]">{it.url_redacted}</div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          <StatusBadge tone="neutral" label={it.protocol} />
                          {it.lab_override ? (
                            <StatusBadge tone="warn" label="LAB_OVERRIDE" />
                          ) : null}
                          {it.pinned ? <StatusBadge tone="accent" label="Pinned" /> : null}
                          {it.has_ws ? <StatusBadge tone="accent" label="WS" /> : null}
                          {it.is_binary ? <StatusBadge tone="neutral" label="Binary" /> : null}
                        </div>
                      </td>
                      <td data-label="Status">
                        {it.status_code !== null ? (
                          <StatusBadge
                            tone={
                              it.status_code >= 500
                                ? "danger"
                                : it.status_code >= 400
                                  ? "warn"
                                  : "ok"
                            }
                            label={String(it.status_code)}
                          />
                        ) : (
                          <StatusBadge tone="neutral" label="Pending" />
                        )}
                      </td>
                      <td data-label="MIME" className="text-xs text-[#c7d4e6] bl-mono">
                        {it.mime_type || "—"}
                      </td>
                      <td data-label="Sizes" className="text-xs text-[#c7d4e6] whitespace-nowrap">
                        {formatBytes(it.request_bytes)} / {formatBytes(it.response_bytes)}
                      </td>
                      <td data-label="Captured" className="text-xs text-[#c7d4e6] whitespace-nowrap">
                        {formatUtc(it.captured_at)}
                      </td>
                      <td data-label="Actions">
                        <button
                          type="button"
                          className="bl-btn bl-btn-secondary"
                          onClick={() => void handleInspect(it.history_id)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {hasMore && nextCursor ? (
            <div>
              <button
                type="button"
                className="bl-btn bl-btn-secondary"
                disabled={busy}
                onClick={() => void runSearch({ append: true, cursor: nextCursor })}
              >
                Load more
              </button>
            </div>
          ) : null}

          {selected ? (
            <section
              className="bl-card flex flex-col gap-4"
              aria-labelledby="hist-detail-heading"
              data-testid="history-detail-panel"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="hist-detail-heading" className="text-lg font-semibold text-[#e6edf6]">
                  {selected.method} <span className="bl-mono text-sm">{selected.url_redacted}</span>
                </h2>
                <div className="flex flex-wrap gap-2">
                  {canMutateOrReveal ? (
                    <>
                      <button
                        type="button"
                        className="bl-btn bl-btn-secondary"
                        disabled={busy}
                        onClick={() => void handleTogglePin()}
                      >
                        {selected.pinned ? "Unpin" : "Pin"}
                      </button>
                      <button
                        type="button"
                        className="bl-btn bl-btn-danger"
                        disabled={busy}
                        onClick={() => setDeleteTarget(selected)}
                      >
                        Delete item
                      </button>
                    </>
                  ) : null}
                  <button
                    type="button"
                    className="bl-btn bl-btn-secondary"
                    onClick={() => {
                      clearRevealed();
                      setSelected(null);
                    }}
                  >
                    Close
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 text-xs text-[#93a4bc]">
                <span>Parse: {selected.body_parse_status}</span>
                <span>·</span>
                <span>TLS: {selected.tls_version || "none"}</span>
                <span>·</span>
                <span>Duration: {selected.duration_ms} ms</span>
                {selected.request_truncated ? <span>· Request truncated</span> : null}
                {selected.response_truncated ? <span>· Response truncated</span> : null}
              </div>

              <p className="text-xs text-[#93a4bc]">
                Captured content is rendered strictly as escaped plain text, never as HTML.
              </p>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-[#e6edf6]">
                      Request Preview (redacted)
                    </h3>
                    {canMutateOrReveal ? (
                      <button
                        type="button"
                        className="bl-btn bl-btn-secondary"
                        disabled={busy}
                        onClick={() => void handleReveal("request")}
                      >
                        Reveal request
                      </button>
                    ) : null}
                  </div>
                  <pre className="rounded border border-[#263244] bg-[#0b1016] p-3 text-xs bl-mono whitespace-pre-wrap break-all max-h-72 overflow-auto text-[#e6edf6]">
                    {selected.request_preview_redacted ?? "Preview unavailable."}
                  </pre>
                </div>

                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-[#e6edf6]">
                      Response Preview (redacted)
                    </h3>
                    {canMutateOrReveal ? (
                      <button
                        type="button"
                        className="bl-btn bl-btn-secondary"
                        disabled={busy}
                        onClick={() => void handleReveal("response")}
                      >
                        Reveal response
                      </button>
                    ) : null}
                  </div>
                  <pre className="rounded border border-[#263244] bg-[#0b1016] p-3 text-xs bl-mono whitespace-pre-wrap break-all max-h-72 overflow-auto text-[#e6edf6]">
                    {selected.response_preview_redacted ?? "Preview unavailable."}
                  </pre>
                </div>
              </div>

              {revealed ? (
                <div
                  role="status"
                  data-testid="revealed-content-box"
                  className="rounded-lg border border-amber-700 bg-[#2a210c] p-4 flex flex-col gap-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-amber-100">
                    <span className="font-semibold">
                      Unredacted {revealed.data.part} (audited — auto-hides in{" "}
                      <span data-testid="reveal-countdown">{revealed.secondsLeft}s</span>)
                    </span>
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={clearRevealed}
                    >
                      Hide now
                    </button>
                  </div>
                  <pre className="rounded border border-amber-800 bg-[#0b1016] p-3 text-xs bl-mono whitespace-pre-wrap break-all max-h-80 overflow-auto text-[#e6edf6]">
                    {revealed.data.is_empty
                      ? "(empty payload)"
                      : revealed.data.content_utf8 !== null
                        ? revealed.data.content_utf8
                        : `(binary payload, base64)\n${revealed.data.content_b64}`}
                  </pre>
                </div>
              ) : null}

              {selected.ws_messages.length > 0 ? (
                <div className="flex flex-col gap-2">
                  <h3 className="text-sm font-semibold text-[#e6edf6]">
                    WebSocket Messages ({selected.ws_messages.length})
                  </h3>
                  <ul className="flex flex-col gap-2 list-none p-0 m-0">
                    {selected.ws_messages.map((wm) => (
                      <li
                        key={wm.message_id}
                        className="rounded border border-[#263244] bg-[#0b1016] p-3 text-xs flex flex-col gap-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="bl-mono text-[#c7d4e6]">
                            #{wm.seq_no} {wm.direction} ({wm.opcode}, {formatBytes(wm.payload_bytes)})
                          </span>
                          {canMutateOrReveal ? (
                            <button
                              type="button"
                              className="bl-btn bl-btn-secondary"
                              disabled={busy}
                              onClick={() => void handleReveal("ws_message", wm.message_id)}
                            >
                              Reveal frame
                            </button>
                          ) : null}
                        </div>
                        <pre className="bl-mono whitespace-pre-wrap break-all text-[#e6edf6] m-0">
                          {wm.preview_redacted ?? "Preview unavailable."}
                        </pre>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {canMutateOrReveal ? (
                <form
                  onSubmit={handleSaveMeta}
                  className="flex flex-col gap-3 pt-3 border-t border-[#263244]"
                >
                  <div className="flex flex-col gap-1">
                    <label htmlFor="hist-edit-notes" className="text-xs font-medium text-[#c7d4e6]">
                      Notes (secrets automatically redacted)
                    </label>
                    <textarea
                      id="hist-edit-notes"
                      className="bl-textarea text-xs"
                      rows={3}
                      maxLength={16384}
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <label htmlFor="hist-edit-tags" className="text-xs font-medium text-[#c7d4e6]">
                      Tags (comma-separated, max 20)
                    </label>
                    <input
                      id="hist-edit-tags"
                      type="text"
                      className="bl-input text-xs"
                      value={editTags}
                      onChange={(e) => setEditTags(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="bl-btn bl-btn-primary self-start" disabled={busy}>
                    Save notes &amp; tags
                  </button>
                </form>
              ) : (
                <p className="text-xs text-[#93a4bc] pt-2 border-t border-[#263244]">
                  Viewers have read-only access to redacted history. Single-item reveal, pinning,
                  editing, and deletion are disabled.
                </p>
              )}
            </section>
          ) : null}
        </>
      ) : null}

      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete history item?"
        description="This permanently removes the captured exchange and encrypted blobs (blocked with 423 if legal hold is active)."
        confirmLabel="Delete item"
        danger
        busy={busy}
        onConfirm={handleDeleteSingle}
        onClose={() => setDeleteTarget(null)}
      />

      <dialog
        ref={bulkDialogRef}
        aria-labelledby="bulk-del-title"
        onClose={() => {
          if (bulkDialogRef.current) bulkDialogRef.current.returnValue = "";
          if (bulkOpen) setBulkOpen(false);
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleBulkDelete();
          }}
          className="p-6 flex flex-col gap-4"
        >
          <h1 id="bulk-del-title" className="text-lg font-semibold text-[#e6edf6]">
            Bulk delete filtered history?
          </h1>
          <p className="text-sm text-[#93a4bc]">
            Requires MFA step-up and an exact count match. Blocked if legal hold is active.
          </p>
          <div className="flex flex-col gap-1">
            <label htmlFor="bulk-count" className="text-xs font-medium text-[#e6edf6]">
              Confirm exact matched record count
            </label>
            <input
              id="bulk-count"
              type="number"
              min={0}
              required
              className="bl-input bl-mono"
              value={bulkConfirmCount}
              onChange={(e) => setBulkConfirmCount(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor="bulk-reason" className="text-xs font-medium text-[#e6edf6]">
              Reason
            </label>
            <input
              id="bulk-reason"
              type="text"
              required
              maxLength={256}
              className="bl-input"
              value={bulkReason}
              onChange={(e) => setBulkReason(e.target.value)}
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-[#e6edf6]">
            <input
              type="checkbox"
              checked={bulkIncludeProtected}
              onChange={(e) => setBulkIncludeProtected(e.target.checked)}
            />
            Include pinned and Organizer-linked items
          </label>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              autoFocus
              disabled={busy}
              onClick={() => bulkDialogRef.current?.close()}
            >
              Cancel
            </button>
            <button type="submit" className="bl-btn bl-btn-danger" disabled={busy}>
              {busy ? "Deleting..." : "Confirm bulk delete"}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
