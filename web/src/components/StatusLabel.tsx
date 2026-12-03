const STATUS_ICON = { critical: "✕", warning: "!", ok: "✓" } as const;

/** A health status with its icon and word, so it does not rely on color alone. */
export function StatusLabel({ status }: { status: "ok" | "warning" | "critical" }) {
  const cls = status === "ok" ? "status-good" : status === "warning" ? "status-warning" : "status-critical";
  return <span className={`status-label ${cls}`}>{STATUS_ICON[status]} {status === "ok" ? "OK" : status === "warning" ? "Warning" : "Critical"}</span>;
}
