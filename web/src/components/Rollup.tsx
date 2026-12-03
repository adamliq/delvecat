import { StatTile, StatTiles } from "./StatTile";
import type { Rollup } from "../lib/domains";

/** Health, sensitivity and cleanup counts for a domain or data product. */
export function RollupTiles({ r, browse, riskPending }: { r: Rollup; browse?: string; /** The risk map is still being worked out. */ riskPending?: boolean }) {
  return (
    <StatTiles label="Assets">
      <StatTile value={r.total.toLocaleString()} label="assets" to={browse} note={browse ? "browse them" : undefined} />
      <StatTile value={(r.critical + r.warning).toLocaleString()} label="with health findings" note={r.critical ? `${r.critical} critical` : undefined}
        severity={r.critical ? "critical" : r.warning ? "warning" : undefined} />
      {riskPending
        ? <StatTile value="…" label="at risk from upstream problems" note="working it out" />
        : <StatTile value={r.atRisk.toLocaleString()} label="at risk from upstream problems" severity={r.atRisk ? "warning" : undefined} />}
      <StatTile value={r.sensitive.toLocaleString()} label="hold sensitive data" />
      <StatTile value={r.undocumented.toLocaleString()} label="without a description" />
      <StatTile value={r.unused.toLocaleString()} label="unused" />
    </StatTiles>
  );
}
