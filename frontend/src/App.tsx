import { useCallback, useEffect } from "react";
import { useRouter } from "./lib/router";
import { AuthProvider, useAuth } from "./state/auth";
import { KillSwitchProvider } from "./state/killSwitch";
import { AppShell } from "./components/AppShell";
import { StepUpModal } from "./components/StepUpModal";
import { LoginPage } from "./pages/LoginPage";
import { MfaVerifyPage } from "./pages/MfaVerifyPage";
import { MfaEnrollPage } from "./pages/MfaEnrollPage";
import { SecurityPage } from "./pages/SecurityPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { ProjectOverviewPage } from "./pages/ProjectOverviewPage";
import { ScopePage } from "./pages/ScopePage";
import { AuthorizationsPage } from "./pages/AuthorizationsPage";
import { ProxyCaPage } from "./pages/ProxyCaPage";
import { InterceptPage } from "./pages/InterceptPage";
import { HistoryPage } from "./pages/HistoryPage";
import { ProjectAuditPage } from "./pages/ProjectAuditPage";
import { AdminUsersPage } from "./pages/AdminUsersPage";
import { AdminLabTargetsPage } from "./pages/AdminLabTargetsPage";
import { AdminAuditPage } from "./pages/AdminAuditPage";

function AppRoutes({
  pathname,
  route,
  navigate,
}: ReturnType<typeof useRouter>) {
  const { status, stepUpOpen, resolveStepUp } = useAuth();

  useEffect(() => {
    if (status === "loading") return;
    if (status === "unauthenticated" && route.name !== "login") {
      navigate("/login", { replace: true });
    } else if (status === "enrollment_only" && route.name !== "mfa_enroll") {
      navigate("/mfa/enroll", { replace: true });
    } else if (status === "mfa_pending" && route.name !== "mfa_verify") {
      navigate("/mfa/verify", { replace: true });
    } else if (
      status === "active" &&
      (route.name === "login" || route.name === "mfa_verify" || route.name === "mfa_enroll")
    ) {
      navigate("/projects", { replace: true });
    }
  }, [navigate, route.name, status]);

  if (status === "loading") {
    return (
      <main className="min-h-screen flex items-center justify-center bg-[#0b1016] text-[#93a4bc]">
        <p role="status">Checking session...</p>
      </main>
    );
  }

  if (status === "unauthenticated") {
    return <LoginPage navigate={navigate} />;
  }

  if (status === "enrollment_only") {
    return <MfaEnrollPage />;
  }

  if (status === "mfa_pending") {
    return <MfaVerifyPage />;
  }

  let content = <ProjectsPage navigate={navigate} />;
  if (route.name === "security") {
    content = <SecurityPage />;
  } else if (route.name === "project_overview") {
    content = <ProjectOverviewPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_scope") {
    content = <ScopePage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_authorizations") {
    content = <AuthorizationsPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_proxy") {
    content = <ProxyCaPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_intercept") {
    content = <InterceptPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_history") {
    content = <HistoryPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "project_audit") {
    content = <ProjectAuditPage projectId={route.projectId} navigate={navigate} />;
  } else if (route.name === "admin_users") {
    content = <AdminUsersPage navigate={navigate} />;
  } else if (route.name === "admin_lab_targets") {
    content = <AdminLabTargetsPage navigate={navigate} />;
  } else if (route.name === "admin_audit") {
    content = <AdminAuditPage navigate={navigate} />;
  } else if (route.name === "not_found") {
    content = (
      <div className="bl-card flex flex-col gap-3">
        <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
          Page not found
        </h1>
        <p className="text-sm text-[#93a4bc]">
          The requested page (<code className="bl-mono">{route.path}</code>) is not available.
        </p>
        <a
          href="/projects"
          onClick={(e) => {
            e.preventDefault();
            navigate("/projects");
          }}
          className="text-sm text-sky-300 hover:text-sky-200 underline underline-offset-2 self-start"
        >
          Go to Projects
        </a>
      </div>
    );
  }

  const activeProjectId =
    route.name === "project_overview" ||
    route.name === "project_scope" ||
    route.name === "project_authorizations" ||
    route.name === "project_proxy" ||
    route.name === "project_intercept" ||
    route.name === "project_history" ||
    route.name === "project_audit"
      ? route.projectId
      : null;

  return (
    <KillSwitchProvider activeProjectId={activeProjectId}>
      <AppShell pathname={pathname} navigate={navigate}>
        {content}
      </AppShell>
      <StepUpModal
        open={stepUpOpen}
        onSuccess={(freshCsrf) => resolveStepUp(true, freshCsrf)}
        onCancel={() => resolveStepUp(false)}
      />
    </KillSwitchProvider>
  );
}

export function App() {
  const router = useRouter();
  const handleForceRedirect = useCallback(
    (to: string) => {
      router.navigate(to, { replace: true });
    },
    [router.navigate],
  );

  return (
    <AuthProvider onForceRedirect={handleForceRedirect}>
      <AppRoutes {...router} />
    </AuthProvider>
  );
}
