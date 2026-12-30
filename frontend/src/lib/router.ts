import { useCallback, useEffect, useState } from "react";

export type RouteMatch =
  | { name: "login" }
  | { name: "mfa_verify" }
  | { name: "mfa_enroll" }
  | { name: "security" }
  | { name: "projects" }
  | { name: "project_overview"; projectId: string }
  | { name: "project_scope"; projectId: string }
  | { name: "project_authorizations"; projectId: string }
  | { name: "project_proxy"; projectId: string }
  | { name: "project_intercept"; projectId: string }
  | { name: "project_history"; projectId: string }
  | { name: "project_audit"; projectId: string }
  | { name: "admin_users" }
  | { name: "admin_lab_targets" }
  | { name: "admin_audit" }
  | { name: "not_found"; path: string };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function matchRoute(pathname: string): RouteMatch {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  if (clean === "/login") return { name: "login" };
  if (clean === "/mfa/verify") return { name: "mfa_verify" };
  if (clean === "/mfa/enroll") return { name: "mfa_enroll" };
  if (clean === "/account/security") return { name: "security" };
  if (clean === "/" || clean === "/projects") return { name: "projects" };
  if (clean === "/admin" || clean === "/admin/users") return { name: "admin_users" };
  if (clean === "/admin/lab-targets") return { name: "admin_lab_targets" };
  if (clean === "/admin/audit") return { name: "admin_audit" };
  const projSubMatch =
    /^\/projects\/([^/]+)(?:\/(scope|authorizations|proxy|intercept|history|audit))?$/.exec(clean);
  if (projSubMatch && UUID_RE.test(projSubMatch[1])) {
    const projectId = projSubMatch[1];
    const sub = projSubMatch[2];
    if (!sub) return { name: "project_overview", projectId };
    if (sub === "scope") return { name: "project_scope", projectId };
    if (sub === "authorizations") return { name: "project_authorizations", projectId };
    if (sub === "proxy") return { name: "project_proxy", projectId };
    if (sub === "intercept") return { name: "project_intercept", projectId };
    if (sub === "history") return { name: "project_history", projectId };
    if (sub === "audit") return { name: "project_audit", projectId };
  }
  return { name: "not_found", path: clean };
}

export function routeTitle(route: RouteMatch): string {
  switch (route.name) {
    case "login":
      return "Sign In | BreachLab";
    case "mfa_verify":
      return "Verify MFA | BreachLab";
    case "mfa_enroll":
      return "Set Up MFA | BreachLab";
    case "security":
      return "Security & Sessions | BreachLab";
    case "projects":
      return "Projects | BreachLab";
    case "project_overview":
      return "Project Overview | BreachLab";
    case "project_scope":
      return "Target Scope & Pass-Through | BreachLab";
    case "project_authorizations":
      return "Authorizations & Evidence | BreachLab";
    case "project_proxy":
      return "Proxy & CA Setup | BreachLab";
    case "project_intercept":
      return "Intercept Queue | BreachLab";
    case "project_history":
      return "Proxy History | BreachLab";
    case "project_audit":
      return "Project Audit Log | BreachLab";
    case "admin_users":
      return "Admin Users | BreachLab";
    case "admin_lab_targets":
      return "Admin Lab Targets | BreachLab";
    case "admin_audit":
      return "Global Audit Log | BreachLab";
    case "not_found":
      return "Not Found | BreachLab";
  }
}

export function useRouter(): {
  pathname: string;
  route: RouteMatch;
  navigate: (to: string, options?: { replace?: boolean }) => void;
} {
  const [pathname, setPathname] = useState<string>(() => window.location.pathname || "/");

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname || "/");
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const navigate = useCallback((to: string, options?: { replace?: boolean }) => {
    const target = to.startsWith("/") ? to : `/${to}`;
    if (options?.replace) {
      window.history.replaceState(null, "", target);
    } else if (window.location.pathname !== target) {
      window.history.pushState(null, "", target);
    }
    setPathname(target);
  }, []);

  const route = matchRoute(pathname);
  useEffect(() => {
    document.title = routeTitle(route);
  }, [route.name]);

  return { pathname, route, navigate };
}
