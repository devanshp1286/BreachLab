import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiDownload, apiRequest, triggerBlobDownload } from "../lib/api";
import { formatUtc } from "../lib/format";
import type { AuditEventItem, AuditVerifyResult, ProjectSummary } from "../lib/types";
import { AdminTabs } from "../components/AdminTabs";
import { ErrorBanner } from "../components/ErrorBanner";
import { StatusBadge } from "../components/StatusBadge";

const PAGE_LIMIT = 50;

function outcomeTone(outcome: string): "ok" | "danger" | "warn" | "neutral" {
  switch (outcome) {
    case "success":
    case "allowed":
      return "ok";
    case "denied":
    case "failure":
      return "danger";
    default:
      return "neutral";
  }
}

export function AdminAuditPage({ navigate }: { navigate: (to: string) => void }) {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [projectFilter, setProjectFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [sinceFilter, setSinceFilter] = useState("");
  const [untilFilter, setUntilFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const loadEvents = useCallback(
    async (nextOffset: number) => {
      setLoading(true);
      setError(null);
      try {
        const qs = new URLSearchParams();
        qs.set("limit", String(PAGE_LIMIT));
        qs.set("offset", String(nextOffset));
        if (projectFilter.trim()) qs.set("project_id", projectFilter.trim());
        if (actionFilter.trim()) qs.set("action", actionFilter.trim());
        if (outcomeFilter) qs.set("outcome", outcomeFilter);
        if (sinceFilter.trim()) qs.set("since", sinceFilter.trim());
        if (untilFilter.trim()) qs.set("until", untilFilter.trim());

        const [evRes, pRes] = await Promise.all([
          apiRequest<{ events: AuditEventItem[]; offset: number }>(
            `/api/v1/audit/events?${qs.toString()}`,
          ),
          apiRequest<{ projects: ProjectSummary[] }>("/api/v1/projects").catch(() => ({
            projects: [] as ProjectSummary[],
          })),
        ]);
        setEvents(evRes.events);
        setProjects(pRes.projects);
        setOffset(nextOffset);
      } catch (err) {
        setError(err);
      } finally {
        setLoading(false);
      }
    },
    [actionFilter, outcomeFilter, projectFilter, sinceFilter, untilFilter],
  );

  useEffect(() => {
    void loadEvents(0);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const handleFilterSubmit = (e: FormEvent) => {
    e.preventDefault();
    void loadEvents(0);
  };

  const handleVerify = async () => {
    setError(null);
    setNotice(null);
    setVerifying(true);
    try {
      const res = await apiRequest<AuditVerifyResult>("/api/v1/audit/verify");
      setVerifyResult(res);
    } catch (err) {
      setError(err);
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async () => {
    setError(null);
    setNotice(null);
    setExporting(true);
    try {
      const body: Record<string, unknown> = { limit: 5000 };
      if (projectFilter.trim()) body.project_id = projectFilter.trim();
      if (actionFilter.trim()) body.action = actionFilter.trim();
      if (outcomeFilter) body.outcome = outcomeFilter;
      if (sinceFilter.trim()) body.since = sinceFilter.trim();
      if (untilFilter.trim()) body.until = untilFilter.trim();
      const res = await apiDownload("/api/v1/audit/export", {
        method: "POST",
        body,
        fallbackFilename: "breachlab-audit-export.json",
      });
      triggerBlobDownload(res.blob, res.filename);
      setNotice(`Exported audit bundle "${res.filename}".`);
    } catch (err) {
      setError(err);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Global Audit Log &amp; Integrity Verification
        </h1>
        <p className="mt-1 text-sm text-[#93a4bc]">
          Append-only, hash-chained audit events across the platform. Accessible to Administrators
          and Auditors. Exporting requires fresh MFA step-up.
        </p>
      </div>

      <AdminTabs active="audit" navigate={navigate} />

      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}
      <ErrorBanner error={error} />

      <section className="bl-card flex flex-col gap-3" aria-labelledby="verify-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="verify-heading" className="text-lg font-semibold text-[#e6edf6]">
              Hash-Chain Integrity
            </h2>
            <p className="text-xs text-[#93a4bc]">
              Verifies every sequence number and SHA-256 link against the chain head. Without an
              external checkpoint stored outside PostgreSQL, tail truncation cannot be detected from
              database state alone.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              disabled={verifying}
              onClick={() => void handleVerify()}
            >
              {verifying ? "Verifying..." : "Verify chain integrity"}
            </button>
            <button
              type="button"
              className="bl-btn bl-btn-primary"
              disabled={exporting}
              onClick={() => void handleExport()}
            >
              {exporting ? "Exporting..." : "Export audit bundle"}
            </button>
          </div>
        </div>

        {verifyResult ? (
          <div
            role="status"
            className={`rounded-lg border px-4 py-3 text-sm flex flex-col gap-1 ${
              verifyResult.integrity_status === "OK"
                ? "border-emerald-800 bg-[#0d271f] text-emerald-100"
                : "border-red-900 bg-[#2d1419] text-red-100"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge
                tone={verifyResult.integrity_status === "OK" ? "ok" : "danger"}
                label={verifyResult.integrity_status}
              />
              <span>Checked {verifyResult.checked_count} event(s)</span>
              <span className="bl-mono text-xs">head seq #{verifyResult.head_seq_no}</span>
            </div>
            <div className="bl-mono text-xs break-all">
              Head hash: {verifyResult.head_event_hash}
            </div>
            {verifyResult.failure_reason ? (
              <div className="text-xs font-semibold">
                Failure: {verifyResult.failure_reason} (first invalid seq{" "}
                {verifyResult.first_invalid_seq_no ?? "unknown"})
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      <form
        onSubmit={handleFilterSubmit}
        className="bl-card grid grid-cols-1 md:grid-cols-6 gap-3 items-end"
      >
        <div className="flex flex-col gap-1">
          <label htmlFor="ga-project" className="text-xs font-semibold text-[#c7d4e6]">
            Project
          </label>
          <select
            id="ga-project"
            className="bl-select"
            value={projectFilter}
            onChange={(e) => setProjectFilter(e.target.value)}
          >
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p.project_id} value={p.project_id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="ga-action" className="text-xs font-semibold text-[#c7d4e6]">
            Action
          </label>
          <input
            id="ga-action"
            type="text"
            className="bl-input bl-mono text-sm"
            placeholder="admin.user_created"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="ga-outcome" className="text-xs font-semibold text-[#c7d4e6]">
            Outcome
          </label>
          <select
            id="ga-outcome"
            className="bl-select"
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
          >
            <option value="">All</option>
            <option value="success">success</option>
            <option value="allowed">allowed</option>
            <option value="denied">denied</option>
            <option value="failure">failure</option>
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="ga-since" className="text-xs font-semibold text-[#c7d4e6]">
            Since (ISO UTC)
          </label>
          <input
            id="ga-since"
            type="text"
            className="bl-input bl-mono text-sm"
            placeholder="2026-12-01T00:00:00Z"
            value={sinceFilter}
            onChange={(e) => setSinceFilter(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="ga-until" className="text-xs font-semibold text-[#c7d4e6]">
            Until (ISO UTC)
          </label>
          <input
            id="ga-until"
            type="text"
            className="bl-input bl-mono text-sm"
            placeholder="2026-12-31T23:59:59Z"
            value={untilFilter}
            onChange={(e) => setUntilFilter(e.target.value)}
          />
        </div>
        <button type="submit" className="bl-btn bl-btn-primary" disabled={loading}>
          Apply filters
        </button>
      </form>

      {loading ? (
        <p className="text-sm text-[#93a4bc]" role="status">
          Loading global audit events...
        </p>
      ) : (
        <div className="flex flex-col gap-3">
          <div tabIndex={0} role="region" aria-labelledby="ga-table-caption" className="table-wrapper">
            <table className="bl-table">
              <caption id="ga-table-caption">
                Global audit events (offset {offset}, showing {events.length})
              </caption>
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">Action</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Role</th>
                  <th scope="col">Target &amp; Metadata</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-sm text-[#93a4bc]">
                      No audit events match the current filter.
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => (
                    <tr key={ev.event_id}>
                      <th scope="row" className="bl-mono text-xs">#{ev.seq_no}</th>
                      <td data-label="Time (UTC)" className="text-xs whitespace-nowrap">
                        {formatUtc(ev.occurred_at)}
                      </td>
                      <td data-label="Action" className="bl-mono text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{ev.action}</span>
                          {ev.lab_override ? (
                            <StatusBadge tone="warn" label="LAB_OVERRIDE" />
                          ) : null}
                        </div>
                      </td>
                      <td data-label="Outcome">
                        <StatusBadge tone={outcomeTone(ev.outcome)} label={ev.outcome} />
                      </td>
                      <td data-label="Role" className="text-xs">{ev.actor_role}</td>
                      <td data-label="Target & Metadata" className="text-xs">
                        <div className="bl-mono text-[#c7d4e6]">
                          {ev.target_resource_type}
                          {ev.target_resource_id ? `: ${ev.target_resource_id.slice(0, 12)}` : ""}
                          {ev.reason_code ? ` (${ev.reason_code})` : ""}
                        </div>
                        {Object.keys(ev.metadata || {}).length > 0 ? (
                          <pre className="mt-1 m-0 max-w-md overflow-x-auto rounded border border-[#263244] bg-[#080c11] p-2 text-[11px] bl-mono text-[#93a4bc]">
                            {JSON.stringify(ev.metadata, null, 2)}
                          </pre>
                        ) : null}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex justify-between">
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              disabled={offset === 0 || loading}
              onClick={() => void loadEvents(Math.max(0, offset - PAGE_LIMIT))}
            >
              Previous
            </button>
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              disabled={events.length < PAGE_LIMIT || loading}
              onClick={() => void loadEvents(offset + PAGE_LIMIT)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
