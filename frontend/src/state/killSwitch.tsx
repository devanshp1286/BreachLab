import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { apiRequest } from "../lib/api";
import type {
  GlobalKillSwitchState,
  ProjectKillSwitchState,
  ProjectSummary,
} from "../lib/types";
import { useAuth } from "./auth";

interface KillSwitchContextValue {
  globalState: GlobalKillSwitchState | null;
  projectState: ProjectKillSwitchState | null;
  activeProjectId: string | null;
  activeProjectRole: string | null;
  busy: boolean;
  error: unknown;
  canEngageGlobal: boolean;
  canEngageProject: boolean;
  canResumeGlobal: boolean;
  canResumeProject: boolean;
  clearError: () => void;
  refreshKillSwitch: (projectId?: string | null) => Promise<void>;
  engageStopAll: () => Promise<void>;
  resumeGlobal: (reason: string) => Promise<void>;
  resumeProject: (reason: string) => Promise<void>;
}

const KillSwitchContext = createContext<KillSwitchContextValue | null>(null);

export function KillSwitchProvider({
  activeProjectId,
  children,
}: {
  activeProjectId: string | null;
  children: ReactNode;
}) {
  const { status, me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const isAuditor = me?.platform_role === "auditor";

  const [globalState, setGlobalState] = useState<GlobalKillSwitchState | null>(null);
  const [projectState, setProjectState] = useState<ProjectKillSwitchState | null>(null);
  const [activeProjectRole, setActiveProjectRole] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const refreshKillSwitch = useCallback(
    async (explicitProjectId?: string | null) => {
      if (status !== "active" || !me) {
        setGlobalState(null);
        setProjectState(null);
        setActiveProjectRole(null);
        return;
      }
      const pid = explicitProjectId === undefined ? activeProjectId : explicitProjectId;

      if (isAdmin) {
        try {
          const g = await apiRequest<GlobalKillSwitchState>("/api/v1/admin/kill-switch", {
            skipStepUpPrompt: true,
          });
          setGlobalState(g);
        } catch {
          // Leave previous state if transiently unavailable; Stop-All stays callable.
        }
      } else {
        setGlobalState(null);
      }

      if (pid && !isAuditor) {
        try {
          const [proj, ks] = await Promise.all([
            apiRequest<ProjectSummary>(`/api/v1/projects/${pid}`, { skipStepUpPrompt: true }),
            apiRequest<ProjectKillSwitchState>(`/api/v1/projects/${pid}/kill-switch`, {
              skipStepUpPrompt: true,
            }),
          ]);
          setActiveProjectRole(proj.project_role ?? null);
          setProjectState(ks);
        } catch {
          setProjectState(null);
          setActiveProjectRole(null);
        }
      } else {
        setProjectState(null);
        setActiveProjectRole(null);
      }
    },
    [activeProjectId, isAdmin, isAuditor, me, status],
  );

  useEffect(() => {
    void refreshKillSwitch(activeProjectId);
  }, [activeProjectId, refreshKillSwitch]);

  const canEngageGlobal = status === "active" && isAdmin;
  const canEngageProject =
    status === "active" &&
    Boolean(activeProjectId) &&
    (isAdmin || activeProjectRole === "project_owner" || activeProjectRole === "tester");
  const canResumeGlobal = canEngageGlobal;
  const canResumeProject =
    status === "active" &&
    Boolean(activeProjectId) &&
    (isAdmin || activeProjectRole === "project_owner");

  const engageStopAll = useCallback(async () => {
    if (status !== "active" || busy) return;
    if (!canEngageGlobal && !canEngageProject) return;
    setBusy(true);
    setError(null);
    try {
      if (canEngageGlobal) {
        const res = await apiRequest<GlobalKillSwitchState>("/api/v1/admin/stop-all", {
          method: "POST",
          body: { reason: "Emergency Stop-All engaged from top bar" },
          skipStepUpPrompt: true,
        });
        setGlobalState(res);
        if (activeProjectId) {
          setProjectState((prev) =>
            prev ? { ...prev, global_stopped: true, effective_stopped: true } : prev,
          );
        }
      } else if (activeProjectId) {
        const res = await apiRequest<ProjectKillSwitchState>(
          `/api/v1/projects/${activeProjectId}/stop-all`,
          {
            method: "POST",
            body: { reason: "Emergency Stop-All engaged from top bar" },
            skipStepUpPrompt: true,
          },
        );
        setProjectState(res);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }, [activeProjectId, busy, canEngageGlobal, canEngageProject, status]);

  const resumeGlobal = useCallback(
    async (reason: string) => {
      setBusy(true);
      setError(null);
      try {
        const res = await apiRequest<GlobalKillSwitchState>("/api/v1/admin/resume", {
          method: "POST",
          body: { reason: reason.trim() },
        });
        setGlobalState(res);
        if (activeProjectId) {
          await refreshKillSwitch(activeProjectId);
        }
      } catch (err) {
        setError(err);
        throw err;
      } finally {
        setBusy(false);
      }
    },
    [activeProjectId, refreshKillSwitch],
  );

  const resumeProject = useCallback(
    async (reason: string) => {
      if (!activeProjectId) return;
      setBusy(true);
      setError(null);
      try {
        const res = await apiRequest<ProjectKillSwitchState>(
          `/api/v1/projects/${activeProjectId}/resume`,
          {
            method: "POST",
            body: { reason: reason.trim() },
          },
        );
        setProjectState(res);
      } catch (err) {
        setError(err);
        throw err;
      } finally {
        setBusy(false);
      }
    },
    [activeProjectId],
  );

  // Global emergency keyboard shortcut: Ctrl+Shift+Esc / Cmd+Shift+Esc (instant, zero confirm modal).
  useEffect(() => {
    if (!canEngageGlobal && !canEngageProject) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.repeat) return;
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key === "Escape") {
        e.preventDefault();
        void engageStopAll();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [canEngageGlobal, canEngageProject, engageStopAll]);

  return (
    <KillSwitchContext.Provider
      value={{
        globalState,
        projectState,
        activeProjectId,
        activeProjectRole,
        busy,
        error,
        canEngageGlobal,
        canEngageProject,
        canResumeGlobal,
        canResumeProject,
        clearError: () => setError(null),
        refreshKillSwitch,
        engageStopAll,
        resumeGlobal,
        resumeProject,
      }}
    >
      {children}
    </KillSwitchContext.Provider>
  );
}

export function useKillSwitch(): KillSwitchContextValue {
  const ctx = useContext(KillSwitchContext);
  if (!ctx) {
    throw new Error("useKillSwitch must be used inside KillSwitchProvider");
  }
  return ctx;
}
