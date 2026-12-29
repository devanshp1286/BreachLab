import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiRequest } from "../lib/api";
import type { ProjectSummary } from "../lib/types";
import { useAuth } from "../state/auth";
import { ErrorBanner } from "../components/ErrorBanner";
import { StatusBadge } from "../components/StatusBadge";

function roleBadgeLabel(project: ProjectSummary, isAdmin: boolean, isAuditor: boolean): string {
  if (project.project_role === "project_owner") return "Project Owner";
  if (project.project_role === "tester") return "Tester";
  if (project.project_role === "viewer") return "Viewer";
  if (isAdmin) return "Admin";
  if (isAuditor) return "Auditor (read-only)";
  return "Member";
}

export function ProjectsPage({ navigate }: { navigate: (to: string) => void }) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const isAuditor = me?.platform_role === "auditor";

  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const createDialogRef = useRef<HTMLDialogElement | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [maxAuthzDays, setMaxAuthzDays] = useState("90");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<unknown>(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ projects: ProjectSummary[] }>("/api/v1/projects");
      setProjects(res.projects);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    const dialog = createDialogRef.current;
    if (!dialog) return;
    if (createOpen && !dialog.open) {
      dialog.showModal();
    } else if (!createOpen && dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [createOpen]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setCreating(true);
    try {
      const created = await apiRequest<ProjectSummary>("/api/v1/projects", {
        method: "POST",
        body: {
          slug: slug.trim(),
          name: name.trim(),
          description: description.trim() || null,
          max_authz_days: Number(maxAuthzDays),
        },
      });
      setCreateOpen(false);
      setSlug("");
      setName("");
      setDescription("");
      setMaxAuthzDays("90");
      await loadProjects();
      navigate(`/projects/${created.project_id}`);
    } catch (err) {
      setCreateError(err);
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
            Projects
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">
            Isolated assessment workspaces governed by role-based access control and row-level
            security.
          </p>
        </div>
        {isAdmin ? (
          <button
            type="button"
            className="bl-btn bl-btn-primary"
            onClick={() => {
              setCreateError(null);
              setCreateOpen(true);
            }}
          >
            Create project
          </button>
        ) : null}
      </div>

      <ErrorBanner error={error} title="Unable to load projects" />

      {loading ? (
        <p className="text-sm text-[#93a4bc]" role="status">
          Loading projects...
        </p>
      ) : projects.length === 0 ? (
        <div className="bl-card text-sm text-[#93a4bc]">
          {isAdmin
            ? "No projects exist yet. Create a project to begin."
            : "You are not assigned to any active projects."}
        </div>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="projects-table-caption"
          className="table-wrapper"
        >
          <table className="bl-table">
            <caption id="projects-table-caption">Accessible BreachLab projects</caption>
            <thead>
              <tr>
                <th scope="col">Project</th>
                <th scope="col">Slug</th>
                <th scope="col">Your Role</th>
                <th scope="col">Status</th>
                <th scope="col">Scope Version</th>
                <th scope="col">Legal Hold</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.project_id}>
                  <th scope="row">
                    <a
                      href={`/projects/${p.project_id}`}
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(`/projects/${p.project_id}`);
                      }}
                      className="text-sky-300 hover:text-sky-200 underline underline-offset-2"
                    >
                      {p.name}
                    </a>
                  </th>
                  <td data-label="Slug" className="bl-mono text-xs text-[#c7d4e6]">
                    {p.slug}
                  </td>
                  <td data-label="Your Role">
                    <StatusBadge tone="accent" label={roleBadgeLabel(p, isAdmin, isAuditor)} />
                  </td>
                  <td data-label="Status">
                    <StatusBadge
                      tone={p.status === "active" ? "ok" : "neutral"}
                      label={p.status}
                    />
                  </td>
                  <td data-label="Scope Version" className="bl-mono text-xs text-[#c7d4e6]">
                    v{p.target_scope_version}
                  </td>
                  <td data-label="Legal Hold">
                    {p.legal_hold ? (
                      <StatusBadge tone="warn" label="On hold" />
                    ) : (
                      <span className="text-xs text-[#93a4bc]">None</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {isAdmin ? (
        <dialog
          ref={createDialogRef}
          aria-labelledby="create-project-title"
          onClose={() => {
            if (createDialogRef.current) createDialogRef.current.returnValue = "";
            setCreateOpen(false);
          }}
        >
          <form onSubmit={handleCreate} className="p-6 flex flex-col gap-4" method="post">
            <div>
              <h1 id="create-project-title" className="text-lg font-semibold text-[#e6edf6]">
                Create project
              </h1>
              <p className="mt-1 text-sm text-[#93a4bc]">
                Slug must be 3–63 lowercase alphanumeric or hyphen characters.
              </p>
            </div>

            <ErrorBanner error={createError} title="Could not create project" />

            <div className="flex flex-col gap-1.5">
              <label htmlFor="proj-name" className="text-sm font-medium text-[#e6edf6]">
                Project name
              </label>
              <input
                id="proj-name"
                name="name"
                type="text"
                className="bl-input"
                required
                autoFocus
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="proj-slug" className="text-sm font-medium text-[#e6edf6]">
                Slug
              </label>
              <input
                id="proj-slug"
                name="slug"
                type="text"
                className="bl-input bl-mono"
                required
                minLength={3}
                maxLength={63}
                pattern="[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={slug}
                onChange={(e) => setSlug(e.target.value.toLowerCase())}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="proj-desc" className="text-sm font-medium text-[#e6edf6]">
                Description (optional)
              </label>
              <textarea
                id="proj-desc"
                name="description"
                className="bl-textarea"
                rows={3}
                maxLength={1000}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="proj-max-days" className="text-sm font-medium text-[#e6edf6]">
                Max authorization duration (days)
              </label>
              <input
                id="proj-max-days"
                name="max_authz_days"
                type="number"
                className="bl-input"
                min={1}
                max={365}
                required
                value={maxAuthzDays}
                onChange={(e) => setMaxAuthzDays(e.target.value)}
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                className="bl-btn bl-btn-secondary"
                disabled={creating}
                onClick={() => createDialogRef.current?.close()}
              >
                Cancel
              </button>
              <button type="submit" className="bl-btn bl-btn-primary" disabled={creating}>
                {creating ? "Creating..." : "Create project"}
              </button>
            </div>
          </form>
        </dialog>
      ) : null}
    </div>
  );
}
