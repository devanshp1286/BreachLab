import type { ReactNode } from "react";
import { useAuth } from "../state/auth";
import { StatusBadge } from "./StatusBadge";

export function AppShell({
  pathname,
  navigate,
  children,
}: {
  pathname: string;
  navigate: (to: string) => void;
  children: ReactNode;
}) {
  const { me, logout, lowRecoveryWarning } = useAuth();

  const onNavClick = (e: React.MouseEvent<HTMLAnchorElement>, to: string) => {
    e.preventDefault();
    navigate(to);
  };

  const roleLabel =
    me?.platform_role === "admin"
      ? "Admin"
      : me?.platform_role === "auditor"
        ? "Auditor"
        : "Standard";

  const isProjects = pathname === "/" || pathname.startsWith("/projects");
  const isSecurity = pathname.startsWith("/account/security");
  const isAdmin = pathname.startsWith("/admin");
  const isAdminUser = me?.platform_role === "admin";
  const isAuditorUser = me?.platform_role === "auditor";

  return (
    <div className="min-h-screen flex flex-col bg-[#0b1016] text-[#e6edf6]">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <header className="border-b border-[#263244] bg-[#121923]">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <a
              href="/projects"
              onClick={(e) => onNavClick(e, "/projects")}
              className="flex items-center gap-2 font-bold text-base tracking-tight text-[#e6edf6] no-underline"
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                width={20}
                height={20}
                className="text-sky-400"
              >
                <path
                  fill="currentColor"
                  d="M12 2 4 5.5v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V5.5L12 2Zm0 3.2 5 2.2v4.3c0 3.4-2.1 6.7-5 7.7-2.9-1-5-4.3-5-7.7V7.4l5-2.2Z"
                />
              </svg>
              <span>BreachLab</span>
            </a>

            <nav aria-label="Primary" className="flex items-center gap-1">
              <a
                href="/projects"
                onClick={(e) => onNavClick(e, "/projects")}
                aria-current={isProjects ? "page" : undefined}
                className={`rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors ${
                  isProjects
                    ? "bg-[#1c2838] text-sky-300 border border-[#314561]"
                    : "text-[#c7d4e6] hover:bg-[#17202d]"
                }`}
              >
                Projects
              </a>
              <a
                href="/account/security"
                onClick={(e) => onNavClick(e, "/account/security")}
                aria-current={isSecurity ? "page" : undefined}
                className={`rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors ${
                  isSecurity
                    ? "bg-[#1c2838] text-sky-300 border border-[#314561]"
                    : "text-[#c7d4e6] hover:bg-[#17202d]"
                }`}
              >
                Security &amp; Sessions
              </a>
              {isAdminUser ? (
                <a
                  href="/admin/users"
                  onClick={(e) => onNavClick(e, "/admin/users")}
                  aria-current={isAdmin ? "page" : undefined}
                  className={`rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors ${
                    isAdmin
                      ? "bg-[#1c2838] text-sky-300 border border-[#314561]"
                      : "text-[#c7d4e6] hover:bg-[#17202d]"
                  }`}
                >
                  Admin
                </a>
              ) : isAuditorUser ? (
                <a
                  href="/admin/audit"
                  onClick={(e) => onNavClick(e, "/admin/audit")}
                  aria-current={isAdmin ? "page" : undefined}
                  className={`rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors ${
                    isAdmin
                      ? "bg-[#1c2838] text-sky-300 border border-[#314561]"
                      : "text-[#c7d4e6] hover:bg-[#17202d]"
                  }`}
                >
                  Global Audit
                </a>
              ) : null}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {me ? (
              <div className="flex items-center gap-2 text-sm">
                <span className="text-[#c7d4e6] max-w-[14rem] truncate">{me.email}</span>
                <StatusBadge
                  tone={
                    me.platform_role === "admin"
                      ? "accent"
                      : me.platform_role === "auditor"
                        ? "warn"
                        : "neutral"
                  }
                  label={roleLabel}
                />
              </div>
            ) : null}
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              onClick={() => void logout()}
            >
              Sign out
            </button>
          </div>
        </div>
      </header>

      {(me?.mfa_reset_banner || lowRecoveryWarning) && (
        <div className="border-b border-amber-800 bg-[#2a210c]">
          <div className="mx-auto max-w-6xl px-4 sm:px-6 py-2.5 text-sm text-amber-100 flex flex-col gap-1" role="status">
            {me?.mfa_reset_banner ? (
              <p>
                <strong>Security notice:</strong> Your MFA configuration was recently reset.
                Please review your active sessions in Security &amp; Sessions.
              </p>
            ) : null}
            {lowRecoveryWarning ? (
              <p>
                <strong>Low recovery codes:</strong> You have {me?.remaining_recovery_codes ?? 0}{" "}
                unused recovery code(s) remaining. Regenerate them in Security &amp; Sessions.
              </p>
            ) : null}
          </div>
        </div>
      )}

      <main id="main-content" className="flex-1 mx-auto w-full max-w-6xl px-4 sm:px-6 py-6">
        {children}
      </main>
    </div>
  );
}
