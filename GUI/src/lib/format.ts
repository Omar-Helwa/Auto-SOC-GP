/** "03m 42s". Returns an em dash when the value is unknown (never 0). */
export function formatDuration(totalSeconds: number | null | undefined): string {
  if (totalSeconds === null || totalSeconds === undefined || !Number.isFinite(totalSeconds) || totalSeconds < 0) return "—";
  const s = Math.floor(totalSeconds);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(sec).padStart(2, "0");
  return h > 0 ? `${h}h ${mm}m ${ss}s` : `${mm}m ${ss}s`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "medium" });
}

export function formatCount(n: number | null | undefined): string {
  return n === null || n === undefined ? "Unavailable" : n.toLocaleString("en-US");
}

/** Metric display: null means unavailable, which must never read as 0. */
export function formatMetric(v: number | null | undefined, digits = 3): string {
  return v === null || v === undefined ? "Unavailable" : Number.isInteger(v) ? String(v) : v.toFixed(digits);
}

export function elapsedSince(iso: string | null, now: number): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.max(0, (now - t) / 1000);
}
