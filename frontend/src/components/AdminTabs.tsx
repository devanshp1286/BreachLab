import { useAuth } from "../state/auth";

export type AdminTab = "users" | "lab_targets" | "audit";

export function AdminTabs({
  active,
  navigate,
}: {
  active: AdminTab;
  navigate: (to: string) => void;
}) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const items: Array<{ key: AdminTab; label: string; href: string }> = [];
  if (isAdmin) {
    items.push({ key: "users", label: "Users & Kill Switch", href: "/admin/users" });
    items.push({ key: "lab_targets", label: "Lab Targets", href: "/admin/lab-targets" });
  }
  items.push({ key: "audit", label: "Global Audit", href: "/admin/audit" });

  return (
    <nav aria-label="Admin sections" className="flex flex-wrap gap-1 border-b border-[#263244] pb-2">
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
