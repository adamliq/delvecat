import type { Entity } from "../generated/catalog";
import { perDayOf } from "../lib/perDay";
import { useCatalog } from "../lib/CatalogContext";
import { measuredAt } from "../lib/health";
import { fmtMB, retentionText, storageOf, storeText, tierNames } from "../lib/storage";
import { durationText, type ReadCost } from "../lib/searchCost";
import { Meter } from "./Meter";
import { StatTile, StatTiles } from "./StatTile";

const fmtAge = (iso: string | undefined, now: number) => {
  if (!iso) return undefined;
  const days = (now - new Date(iso).getTime()) / 86400000;
  return days >= 1 ? `${Math.round(days).toLocaleString()} days` : "less than a day";
};

/** The indexes.conf settings behind the retention, named as btool shows them. */
function SettingNames({ p }: { p: Record<string, unknown> }) {
  const keys = ["frozenTimePeriodInSecs", "maxTotalDataSizeMB", "maxGlobalDataSizeMB", "maxGlobalRawDataSizeMB"].filter((k) => typeof p[k] === "number");
  if (!keys.length) return null;
  return (
    <div className="muted small">
      {keys.map((k, i) => <span key={k}>{i ? " · " : ""}<code>{k} = {(p[k] as number).toLocaleString()}</code></span>)}
    </div>
  );
}

/** An index's key facts, first on its page: what it takes in, holds and keeps, and from what. */
export function IndexKeyFacts({ entity, sourcetypes, hosts, readCost }: { entity: Entity; sourcetypes: number; hosts: number; readCost?: ReadCost }) {
  const p = (entity.properties ?? {}) as Record<string, unknown>;
  const obs = (p.observed ?? {}) as Record<string, unknown>;
  // Events a day as every page counts them: the average of the last seven days, empty days
  // included (Data flow and Data size add these up), with the busiest day beside it.
  const counts = ((obs.dailyEvents as { counts?: number[] } | undefined)?.counts ?? []).slice(-7);
  const perDay = counts.length ? Math.round(perDayOf({ counts, start: "" } as never)) : undefined;
  const busiest = counts.length ? Math.max(...counts) : 0;
  const size = obs.currentDBSizeMB as number | undefined;
  const stored = typeof obs.totalEventCount === "number" ? obs.totalEventCount : undefined;
  const limit = (p.maxGlobalDataSizeMB ?? p.maxTotalDataSizeMB) as number | undefined;
  const lic = obs.licenseMBPerDay as number | undefined;
  const days = p.retentionDays as number | undefined;
  return (
    <StatTiles label="Key facts">
      {perDay !== undefined
        ? <StatTile value={perDay.toLocaleString()} label="events a day" note={`average of ${counts.length === 1 ? "1 day" : `${counts.length} days`}; busiest ${busiest.toLocaleString()}`} />
        : stored !== undefined
          ? <StatTile value={stored.toLocaleString()} label={stored === 1 ? "event stored" : "events stored"} note="events a day not measured" />
          : <StatTile value="—" label="events a day" note="not measured" />}
      {lic !== undefined && <StatTile value={gbDay(lic)} unit="GB" label="license a day" note={lic < 1 ? `${Math.round(lic * 1024).toLocaleString()} KB a day` : undefined} />}
      <StatTile value={size !== undefined ? fmtMB(size) : "—"} label="on disk" note={size !== undefined && limit ? `${Math.round((size / limit) * 100)}% of its ${fmtMB(limit)} cap` : undefined} />
      {days !== undefined && <StatTile value={days.toLocaleString()} label="days kept" note="then frozen" />}
      <StatTile value={sourcetypes.toLocaleString()} label={sourcetypes === 1 ? "sourcetype" : "sourcetypes"} />
      <StatTile value={hosts.toLocaleString()} label={hosts === 1 ? "host" : "hosts"} />
      {readCost && readCost.perDay > 0 && <StatTile value={`≈ ${durationText(readCost.perDay)}`} label="read cost a day" note={`search time of the ${readCost.searches.toLocaleString()} ${readCost.searches === 1 ? "search" : "searches"} reading it, split among the indexes each reads`} />}
    </StatTiles>
  );
}

/** License a day in GB, as Splunk counts it: two decimals, and "< 0.01" for less. */
export function gbDay(mb: number): string {
  const gb = mb / 1024;
  return gb >= 0.01 || gb === 0 ? gb.toLocaleString(undefined, { maximumFractionDigits: 2 }) : "< 0.01";
}

/** An index's retention and its storage tiers, named as on the instance's own platform
 * (Splunk Cloud or Splunk Enterprise) with the other platform's name alongside. */
export function StoragePanel({ entity }: { entity: Entity }) {
  const { catalog } = useCatalog();
  const s = storageOf(entity);
  const p = (entity.properties ?? {}) as Record<string, unknown>;
  const obs = (p.observed ?? {}) as Record<string, unknown>;
  const retention = retentionText(p);
  if (!s && !retention) return null;
  const cloud = catalog.bundle.instances.find((i) => i.id === entity.instance)?.kind === "splunkCloud";
  const smartStore = s?.model === "smartStore";
  const size = obs.currentDBSizeMB as number | undefined;
  const limit = (p.maxGlobalDataSizeMB ?? p.maxTotalDataSizeMB) as number | undefined;
  // Columns no tier has a value for are left out.
  const tiers = s?.tiers ?? [];
  const cols = {
    size: tiers.some((t) => t.sizeMB != null),
    limit: tiers.some((t) => t.maxSizeMB || t.maxBuckets),
    buckets: tiers.some((t) => t.buckets != null),
  };
  const oldest = fmtAge(obs.earliestEvent as string | undefined, measuredAt(catalog.bundle, entity.instance));
  return (
    <section>
      <h2>Storage and retention</h2>
      <dl className="facts">
        {retention && (
          <div className="fact-pair">
            <dt>{cloud ? "Searchable retention" : "Retention"}</dt>
            <dd>
              {retention}
              <SettingNames p={p} />
            </dd>
          </div>
        )}
        {size != null && limit ? (
          <div className="fact-pair">
            <dt>Size</dt>
            <dd><Meter value={size} max={limit} name="Size used" label={`${fmtMB(size)} of ${fmtMB(limit)}`} /></dd>
          </div>
        ) : null}
        {oldest && <div className="fact-pair"><dt>Oldest data</dt><dd>{oldest} old</dd></div>}
        {s && <div className="fact-pair"><dt>Storage</dt><dd>{smartStore ? "SmartStore (remote object storage)" : cloud ? "Splunk Cloud managed" : "Local (classic) buckets"}</dd></div>}
      </dl>
      {s && (
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">Storage locations</caption>
            <thead>
              <tr>
                <th>{cloud ? "Splunk Cloud" : "Tier"}</th>
                {cloud && <th>Splunk Enterprise</th>}
                <th>Location</th>
                {cols.size && <th>Size</th>}
                {cols.limit && <th>Limit</th>}
                {cols.buckets && <th>Buckets</th>}
              </tr>
            </thead>
            <tbody>
              {s.tiers.map((t) => {
                const n = tierNames(t, smartStore);
                const detail =
                  t.action === "activeArchive" && t.archiveRetentionDays
                    ? `kept ${t.archiveRetentionDays} days`
                    : storeText(t) ?? t.provider;
                return (
                  <tr key={t.tier}>
                    <td>{cloud ? n.cloud : n.enterprise}</td>
                    {cloud && <td className="muted">{n.enterprise}</td>}
                    <td><code>{t.path ?? "—"}</code>{detail ? <span className="muted"> {detail}</span> : null}</td>
                    {cols.size && <td>{t.sizeMB != null ? fmtMB(t.sizeMB) : "—"}</td>}
                    {cols.limit && <td>{t.maxSizeMB ? fmtMB(t.maxSizeMB) : t.maxBuckets ? `${t.maxBuckets} bucket${t.maxBuckets === 1 ? "" : "s"}` : "—"}</td>}
                    {cols.buckets && <td>{t.buckets ?? "—"}</td>}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
