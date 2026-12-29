export function StatusBadge({
  tone,
  label,
}: {
  tone: "ok" | "warn" | "danger" | "neutral" | "accent";
  label: string;
}) {
  const classes: Record<typeof tone, string> = {
    ok: "border-emerald-800 bg-[#0d271f] text-emerald-200",
    warn: "border-amber-800 bg-[#2a210c] text-amber-200",
    danger: "border-red-800 bg-[#2d1419] text-red-200",
    accent: "border-sky-800 bg-[#0d2233] text-sky-200",
    neutral: "border-[#394a63] bg-[#17202d] text-[#c7d4e6]",
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${classes[tone]}`}
    >
      {label}
    </span>
  );
}
