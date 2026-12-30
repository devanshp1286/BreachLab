import type { ProjectRole } from "../lib/types";
import { useAuth } from "../state/auth";

export type ProjectTab =
  | "overview"
  | "scope"
  | "authorizations"
  | "proxy"
  | "intercept"
  | "history"
  | "audit";

export function ProjectTabs({
  projectId,
  active,
  projectRole,
  navigate,
}: {
  projectId: string;
  active: ProjectTab;
  projectRole?: ProjectRole;
  navigate: (to: string) => void;
}) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const isAuditor = me?.platform_role === "auditor";
  const canViewAudit = isAdmin || projectRole === "project_owner";
  const canIntercept = isAdmin || projectRole === "project_owner" || projectRole === "tester";

  const items: Array<{ key: ProjectTab; label: string; href: string }> = [
    { key: "overview", label: "Overview", href: `/projects/${projectId}` },
  ];
  if (!isAuditor) {
    items.push({
      key: "scope",
      label: "Scope & Pass-Through",
      href: `/projects/${projectId}/scope`,
    });
  }
  items.push({
    key: "authorizations",
    label: "Authorizations",
    href: `/projects/${projectId}/authorizations`,
  });
  if (!isAuditor) {
    if (canIntercept) {
      items.push({
        key: "proxy",
        label: "Proxy & CA",
        href: `/projects/${projectId}/proxy`,
      });
      items.push({
        key: "intercept",
        label: "Intercept",
        href: `/projects/${projectId}/intercept`,
      });
    }
    items.push({
      key: "history",
      label: "History",
      href: `/projects/${projectId}/history`,
    });
  }
  if (canViewAudit) {
    items.push({
      key: "audit",
      label: "Audit Log",
      href: `/projects/${projectId}/audit`,
    });
  }

  return (
    <nav aria-label="Project sections" className="flex flex-wrap gap-1 border-b border-[#263244] pb-2">
      {items.map((item) => {
        const isCurrent = item.key === active;
        return (
          <a
            key={item.key}
            href={item.href}
            aria-current={isCurrent ? "page" : undefined}
            onClick={(e) => {
              e.preventDefault();
              navigate(item.href);
            }}
            className={`rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors ${
              isCurrent
                ? "bg-[#1c2838] text-sky-300 border border-[#314561]"
                : "text-[#c7d4e6] hover:bg-[#17202d]"
            }`}
          >
            {item.label}
          </a>
        );
      })}
    </nav>
  );
}
