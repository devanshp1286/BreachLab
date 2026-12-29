export function formatUtc(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function parsePortsCsv(raw: string, allowEmpty: boolean): number[] {
  const trimmed = raw.trim();
  if (!trimmed) {
    if (allowEmpty) return [];
    throw new Error("Ports must contain at least one port number (1–65535), e.g. 443 or 80, 443.");
  }
  const parts = trimmed.split(",").map((s) => s.trim());
  const out: number[] = [];
  for (const part of parts) {
    if (!/^[0-9]+$/.test(part)) {
      throw new Error(`Invalid port value "${part}". Use comma-separated integers from 1 to 65535.`);
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      throw new Error(`Port ${part} is out of range (1–65535).`);
    }
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

export function isoUtcNowOffset(minutesOffset: number): string {
  const d = new Date(Date.now() + minutesOffset * 60_000);
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}
