import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import { formatUtc } from "../lib/format";
import type { AuditEventItem, ProjectSummary } from "../lib/types";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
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

export function ProjectAuditPage({
  projectId,
  navigate,
}: {
  projectId: string;
  navigate: (to: string) => void;
}) {
  const [project, setProject] = useState<ProjectSummary | null>(null);
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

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
        const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
        setProject(p);
        const qs = new URLSearchParams();
        qs.set("limit", String(PAGE_LIMIT));
        qs.set("offset", String(nextOffset));
        if (actionFilter.trim()) qs.set("action", actionFilter.trim());
        if (outcomeFilter) qs.set("outcome", outcomeFilter);
        if (sinceFilter.trim()) qs.set("since", sinceFilter.trim());
        if (untilFilter.trim()) qs.set("until", untilFilter.trim());
        const res = await apiRequest<{ events: AuditEventItem[]; offset: number }>(
          `/api/v1/projects/${projectId}/audit/events?${qs.toString()}`,
        );
        setEvents(res.events);
        setOffset(nextOffset);
      } catch (err) {
        setError(err);
      } finally {
        setLoading(false);
      }
    },
    [actionFilter, outcomeFilter, projectId, sinceFilter, untilFilter],
  );

  useEffect(() => {
    void loadEvents(0);
  }, [projectId]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleFilterSubmit = (e: FormEvent) => {
    e.preventDefault();
    void loadEvents(0);
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <a
          href={`/projects/${projectId}`}
          onClick={(e) => {
            e.preventDefault();
            navigate(`/projects/${projectId}`);
          }}
          className="text-xs text-sky-300 hover:text-sky-200 underline underline-offset-2"
        >
          &larr; {project?.name || "Project"}
        </a>
        <h1 id="main-heading" tabIndex={-1} className="mt-1 text-2xl font-semibold text-[#e6edf6]">
          Project Audit Log
        </h1>
        <p className="mt-1 text-sm text-[#93a4bc]">
          Append-only, hash-chained audit events scoped strictly to this project. Accessible to
          Administrators and the Project Owner only.
        </p>
      </div>

      {project ? (
        <ProjectTabs
          projectId={projectId}
          active="audit"
          projectRole={project.project_role}
          navigate={navigate}
        />
      ) : null}

      <ErrorBanner error={error} />

      <form
        onSubmit={handleFilterSubmit}
        className="bl-card grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
      >
        <div className="flex flex-col gap-1">
          <label htmlFor="pa-action" className="text-xs font-semibold text-[#c7d4e6]">
            Action
          </label>
          <input
            id="pa-action"
            type="text"
            className="bl-input bl-mono text-sm"
            placeholder="scope.widened"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="pa-outcome" className="text-xs font-semibold text-[#c7d4e6]">
            Outcome
          </label>
          <select
            id="pa-outcome"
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
          <label htmlFor="pa-since" className="text-xs font-semibold text-[#c7d4e6]">
            Since (ISO UTC)
          </label>
          <input
            id="pa-since"
            type="text"
            className="bl-input bl-mono text-sm"
            placeholder="2026-12-01T00:00:00Z"
            value={sinceFilter}
            onChange={(e) => setSinceFilter(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="pa-until" className="text-xs font-semibold text-[#c7d4e6]">
            Until (ISO UTC)
          </label>
          <input
            id="pa-until"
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
          Loading audit events...
        </p>
      ) : (
        <div className="flex flex-col gap-3">
          <div tabIndex={0} role="region" aria-labelledby="pa-table-caption" className="table-wrapper">
            <table className="bl-table">
              <caption id="pa-table-caption">
                Project audit events (offset {offset}, showing {events.length})
              </caption>
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">Action</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Actor Role</th>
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
                      <td data-label="Actor Role" className="text-xs">{ev.actor_role}</td>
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
