import { useMemo, useState } from "react";
import { stackRoles } from "../lib/servers";
import { Link } from "react-router-dom";
import { deploymentNeighbours, tierLabel } from "../lib/tiers";
import type { CatalogBundle, Entity, EntityType } from "../generated/catalog";
import { LastBuild } from "../components/LastBuild";
import { ExchangeStatus } from "../components/ExchangeStatus";
import { BROWSER_USAGE_NOTE, BrowserUsagePanel } from "../components/BrowserUsagePanel";
import { PropValue } from "../components/PropValue";
import { HecSummary } from "../components/HecSummary";
import { effectiveDescription } from "../lib/annotate";
import { detectionStatus, detectionsOf } from "../lib/coverage";
import { automationGapSteps, HOME_GAP_MAX } from "../lib/automationGap";
import { useSliced } from "../lib/sliced";
import { useCountedInSlices } from "../lib/useAfterPaint";
import { isCollecting, microsoftCoverage, msScore } from "../lib/microsoftCoverage";
import { StatTile, StatTiles } from "../components/StatTile";
import { flowLater } from "../lib/lineage";
import { daysAgo } from "../lib/healthSeries";
import { edgeCount } from "../lib/edgeStore";
import { useRiskMap } from "../lib/risk";
import { useCatalog } from "../lib/CatalogContext";
import { OBSERVED_TYPES, PRODUCT_LABELS, pluralTypeLabel, TYPE_GROUPS, typeGroup, typeLabel } from "../lib/labels";
import { entityPath, searchPath } from "../lib/routes";
import { recentIds } from "../lib/recent";
import { FollowedPanel } from "../components/FollowedPanel";
import { isBuiltinSetting } from "../lib/search";
import { isSoarObject, productOf } from "../lib/soar";
import { wholeCatalog } from "../lib/stacks";
import { isExposedToEveryone, isSensitiveStore } from "../lib/governance";
import { markWelcomeSeen, welcomeSeen } from "./WelcomePage";

const KIND_LABELS: Record<string, string> = {
  splunkEnterprise: "Splunk Enterprise",
  splunkCloud: "Splunk Cloud",
  soar: "SOAR",
  uba: "UBA",
  deploymentServer: "Deployment Server",
};

const CHANGE_LIMIT = 15;

/** "3 days ago" from now (when a stack was built or imported), in calendar days. */
function agoText(iso: string): string {
  const days = daysAgo(iso);
  if (Number.isNaN(days)) return "";
  return days <= 0 ? "today" : days === 1 ? "yesterday" : `${days} days ago`;
}


function ChangeList({ ids, label }: { ids: string[]; label: string }) {
  const { catalog } = useCatalog();
  if (!ids.length) return null;
  return (
    <div>
      <h3>{label} <span className="muted">({ids.length})</span></h3>
      <ul className="plain-list">
        {ids.slice(0, CHANGE_LIMIT).map((id) => {
          const e = catalog.byId.get(id);
          return (
            <li key={id}>
              {e ? (<><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(id)}>{e.displayName ?? e.name}</Link></>) : id}
            </li>
          );
        })}
        <MoreChanges n={ids.length} />
      </ul>
    </div>
  );
}

/** The last line of a cut change list: how many more, and where they all are. */
function MoreChanges({ n }: { n: number }) {
  if (n <= CHANGE_LIMIT) return null;
  return <li className="muted">…and <Link to="/changes">{(n - CHANGE_LIMIT).toLocaleString()} more</Link></li>;
}

/** An instance's objects with health findings, with the parts that are not zero. */
function InstanceFindings({ counts, id }: { counts?: { critical: number; warning: number }; id: string }) {
  if (!counts || (!counts.critical && !counts.warning)) return null;
  const parts = [
    counts.critical ? `${counts.critical.toLocaleString()} critical` : "",
    counts.warning ? `${counts.warning.toLocaleString()} with warnings` : "",
  ].filter(Boolean);
  return (
    <> · <Link to={`/health?instance=${encodeURIComponent(id)}`} className={counts.critical ? "status-label status-critical" : "status-label status-warning"}>
      {parts.join(", ")}
    </Link></>
  );
}

export function Home() {
  const { catalog } = useCatalog();
  const { bundle } = catalog;
  const byType = useMemo(() => [...catalog.countBy("type").entries()].sort((a, b) => b[1] - a[1]), [catalog]);
  const report = bundle.ingestionReport ?? [];
  const changes = bundle.changes;
  // One pass over the objects for every count here (products, stacks and the governance
  // tile's too), once per catalog: each pass over half a million objects takes tens of ms.
  const counts = useMemo(() => {
    const c = { configured: 0, observed: 0, described: 0, owned: 0, classified: 0, missingRequired: 0, broken: 0, unusedCustom: 0, noIndex: 0, critical: 0, unhealthy: 0, imported: 0, sensitiveStores: 0, exposedToEveryone: 0 };
    const products = new Map<Entity["product"], number>();
    // Built-in settings (time ranges, chart types...) Browse leaves out unless asked: apart.
    const settings = new Map<Entity["product"], number>();
    // Objects and findings per instance (stack), for the instance cards.
    const perInstance = new Map<string, { objects: number; critical: number; warning: number }>();
    // SOAR objects counted by type (as Object types and the Product filter count them), and
    // the Splunk side of SOAR (its add-on, Send to SOAR) apart.
    let soarInSplunk = 0;
    for (const e of bundle.entities) {
      const product = productOf(e);
      if (product === "soar" && !isSoarObject(e)) soarInSplunk++;
      if (isBuiltinSetting(e)) settings.set(product, (settings.get(product) ?? 0) + 1);
      else products.set(product, (products.get(product) ?? 0) + 1);
      let inst = perInstance.get(e.instance);
      if (!inst) perInstance.set(e.instance, (inst = { objects: 0, critical: 0, warning: 0 }));
      inst.objects++;
      if (e.health?.status === "critical") inst.critical++;
      else if (e.health?.status === "warning") inst.warning++;
      // Counted as the Governance page counts them, so the numbers match when you click through.
      if (isSensitiveStore(e)) {
        c.sensitiveStores++;
        if (isExposedToEveryone(e)) c.exposedToEveryone++;
      }
      // Hosts and sources seen in the data are counted apart, and not in the documentation shares.
      if (OBSERVED_TYPES.has(e.type)) c.observed++;
      else {
        c.configured++;
        if (effectiveDescription(e)) c.described++;
        if (e.annotations?.owners?.length) c.owned++;
        if (e.annotations?.classifications?.length) c.classified++;
      }
      if (e.annotations?.missingProperties?.length) c.missingRequired++;
      if (e.lineage?.unresolved?.length) c.broken++;
      if (e.usage?.unused && !e.usage.builtin) c.unusedCustom++;
      if (e.lineage?.implicitIndex) c.noIndex++;
      if (e.health && (e.health.status === "warning" || e.health.status === "critical")) {
        c.unhealthy++; if (e.health.status === "critical") c.critical++;
        // Worked out in the browser (an imported Azure export, Microsoft log gaps): not in the build's trend.
        if (e.health.checks.every((k) => k.check === "azureEventHub" || k.check === "azureToMain" || k.check === "msLogGap")) c.imported++;
      }
    }
    return { ...c, byProduct: [...products.entries()], settingsByProduct: settings, perInstance, soarInSplunk };
  }, [bundle]);
  const { byProduct, settingsByProduct, perInstance, soarInSplunk } = counts;
  const { described, owned, classified, missingRequired, broken, unusedCustom, noIndex, critical } = counts;
  const total = counts.configured || 1;
  // Which detections can fire: worked out just after the page appears (tenths of a second on
  // large catalogs).
  const detections = useCountedInSlices(
    () => detectionsOf(catalog),
    () => ({ n: 0, firing: 0 }),
    (acc, e) => { acc.n++; if (detectionStatus(catalog, e).state === "ready") acc.firing++; },
    (acc) => acc,
    [catalog, bundle],
    25,
    () => flowLater(catalog), // the lineage index each detection's check walks
  );
  const risk = useRiskMap(catalog); // worked out after the page appears
  // Enabled detections that reach no automated response (Coverage's Automation gap), a slice at
  // a time, once the detections are counted, and only on catalogs small enough that a chain walk
  // per detection is light work for the landing page (larger ones: worked out on Coverage).
  const gapLight = detections ? detections.n > 0 && detections.n <= HOME_GAP_MAX : undefined;
  const gap = useSliced(function* () { return gapLight ? yield* automationGapSteps(catalog) : []; }, [catalog, gapLight]);
  // Microsoft cloud log coverage, when any Microsoft add-on input is catalogued.
  const ms = useMemo(() => {
    if (!catalog.ofType("input").some((e) => (e.properties as { microsoft?: unknown } | undefined)?.microsoft)) return undefined;
    const rows = microsoftCoverage(catalog, "", "", { light: true }).rows;
    return {
      n: rows.length, collected: rows.filter((r) => r.state === "collected").length, partly: rows.filter((r) => r.state === "partly").length, score: msScore(rows),
      criticalGaps: rows.filter((r) => r.log.priority === "critical" && !isCollecting(r.state)).length,
    };
  }, [catalog]);
  const atRisk = risk?.size;
  // Whether health was measured (by any stack: one chosen may have no report of its own).
  const healthReport = wholeCatalog(bundle).ingestionReport?.find((r) => r.connector === "health");
  // Counted as the Governance page counts them (not the build's report, which also counts
  // fields); with one stack chosen, that stack's.
  const gov = counts;
  const unhealthy = { length: counts.unhealthy };
  // Built-in settings shown too, so the list holds every configured object the tile counts.
  const undescribed = searchPath({ documented: "no", settings: "1" });
  // Each tile says where it goes: only the first lists the objects that lack it.
  const coverage: [string, number, string, string][] = [
    ["have a description", described, undescribed, "Show the objects that lack it"],
    ["have an owner", owned, "/insights", "Ownership on the Insights page"],
    ["are classified", classified, "/governance", "Classifications on the Governance page"],
  ];
  // A share above zero never reads 0%.
  const share = (n: number) => { const p = Math.round((n / total) * 100); return `${n > 0 && p === 0 ? "<1" : p}%`; };
  const history = bundle.healthHistory ?? [];
  const glance: { num: string | undefined; of?: string; label: string; to: string; title?: string; tone?: "critical" | "warning"; trend?: number[]; note?: string }[] = [
    ...(healthReport ? [
      { num: `${critical} · ${unhealthy.length - critical}`, label: "objects critical · with warnings", to: "/health", tone: critical ? "critical" as const : unhealthy.length ? "warning" as const : undefined,
        trend: history.map((h) => h.critical + h.warning), note: [history.length > 1 ? `last ${history.length} builds` : "", counts.imported ? `${counts.imported} worked out in the browser (Azure and Microsoft logs), not in the trend` : ""].filter(Boolean).join("; ") || undefined, title: "Open the health report" },
      { num: unusedCustom.toLocaleString(), label: "unused objects in custom apps", to: "/health", title: "Cleanup report on the Health page", note: "cleanup report", trend: history.some((h) => h.unused !== undefined) ? history.map((h) => h.unused ?? 0) : undefined },
    ] : []),
    ...(atRisk === undefined
      ? [{ num: undefined, label: "at risk from upstream problems", note: "working it out", to: searchPath({ risk: ["critical", "warning"] }) }]
      : atRisk ? [{ num: atRisk.toLocaleString(), label: "at risk from upstream problems", to: searchPath({ risk: ["critical", "warning"] }), tone: "warning" as const }] : []),
    ...(!detections ? [{ num: undefined, label: "detections can fire", note: "working it out", to: "/coverage" }]
      : detections.n ? [{ num: detections.firing.toLocaleString(), of: detections.n.toLocaleString(), label: "detections can fire", note: "ATT&CK and CIM coverage", to: "/coverage", tone: detections.firing < detections.n ? "warning" as const : undefined, title: "ATT&CK and CIM coverage" }] : []),
    ...(gap?.length ? [{ num: gap.length.toLocaleString(), label: "detections with no automated response", note: gap[0].count ? `busiest: ${gap[0].d.entity.displayName ?? gap[0].d.entity.name}` : "no playbook, automation rule or response action", to: "/coverage?at=automation", title: "Automation gap on the Coverage page" }]
      : gapLight === false && detections && detections.n > 0 ? [{ num: undefined, label: "detections with no automated response", note: "worked out on the Coverage page", to: "/coverage?at=automation", title: "Automation gap on the Coverage page" }] : []),
    ...(ms ? [{ num: `${ms.collected}`, of: `${ms.n}`, label: "Microsoft cloud logs collected", note: `${ms.partly ? `${ms.partly} partly; ` : ""}coverage score ${ms.score}%`,
      // The same split and tone as the page's own tiles; critical gaps open on them.
      to: ms.score < 50 ? "/microsoft-coverage?state=missing" : "/microsoft-coverage", tone: ms.score < 50 ? "critical" as const : ms.score < 80 ? "warning" as const : undefined, title: "Microsoft cloud log coverage" }] : []),
    ...(gov && gov.sensitiveStores > 0 ? [{ num: gov.sensitiveStores.toLocaleString(), label: `sensitive data stores${gov.exposedToEveryone ? `, ${gov.exposedToEveryone.toLocaleString()} readable by every role` : ""}`, to: "/governance", tone: gov.exposedToEveryone ? "warning" as const : undefined }] : []),
    ...(broken ? [{ num: broken.toLocaleString(), label: "objects with broken references", to: searchPath({ issue: "broken reference" }), tone: "warning" as const, title: "Macros, lookups, indexes or saved searches that are missing or not shared" }] : []),
    ...(noIndex ? [{ num: noIndex.toLocaleString(), label: "searches without an index", to: searchPath({ issue: "no index specified" }), title: "Results depend on the user's default indexes" }] : []),
    ...((bundle.structuredProperties?.length ?? 0) > 0 ? [{ num: missingRequired.toLocaleString(), label: "objects missing a required property", to: "/properties", tone: missingRequired ? "warning" as const : undefined }] : []),
    ...((bundle.domains?.length ?? 0) > 0 ? [{ num: `${bundle.domains!.length} · ${bundle.dataProducts?.length ?? 0}`, label: "domains · data products", to: "/domains" }] : []),
  ];
  const recent = recentIds().map((id) => catalog.byId.get(id)).filter((e): e is NonNullable<typeof e> => !!e).slice(0, 10);
  const typeGroups = (() => {
    const by = new Map<string, [string, number][]>();
    for (const [t, n] of byType) by.set(typeGroup(t), [...(by.get(typeGroup(t)) ?? []), [t, n]]);
    return [...TYPE_GROUPS.map(([g]) => g), "Other"].filter((g) => by.has(g)).map((g) => [g, by.get(g)!] as const);
  })();

  return (
    <div className="stack">
      <section>
        <h1>Catalog overview</h1>
        <p className="lede">
          {counts.configured.toLocaleString()} configured objects
          {counts.observed > 0 && <>, {counts.observed.toLocaleString()} hosts and sources seen in the data,</>}
          {" "}and {edgeCount(bundle).toLocaleString()} relationships
          across {bundle.instances.length} instance{bundle.instances.length === 1 ? "" : "s"}.
        </p>
        <WelcomeInvite />
      </section>

      <section>
        <h2>Instances</h2>
        <div className="cards">
          {bundle.instances.map((i) => (
            <div key={i.id} className="card">
              <h3 className="card-title">{i.name}</h3>
              <div className="muted">
                {KIND_LABELS[i.kind] ?? i.kind}
                {i.version && <> · {i.version}</>}
              </div>
              {tierLabel(catalog, i) && <div className="small">{tierLabel(catalog, i)}</div>}
              <DeploymentTiers bundle={bundle} id={i.id} />
              <p className="small stack-counts">
                <Link to={searchPath({ instance: i.id, settings: "1" })}>{(perInstance.get(i.id)?.objects ?? 0).toLocaleString()} objects</Link>{counts.observed > 0 && <span className="muted small"> (hosts and sources included)</span>}
                <InstanceFindings counts={healthReport ? perInstance.get(i.id) : undefined} id={i.id} />
              </p>
              <p className="small muted">
                {i.imported
                  ? <>Imported {i.imported.at ? agoText(i.imported.at) : ""}{i.imported.by ? ` by ${i.imported.by}` : ""}{i.imported.from ? ` from ${i.imported.from.replace(/^(stack|file) /, "")}` : ""}</>
                  : <>Built here {agoText(bundle.generatedAt)}</>}
              </p>
              {(() => { const r = stackRoles(i); return r.length ? <p className="small">Roles: {r.join(", ")}</p> : null; })()}
              <HecSummary hec={(i.properties as Record<string, unknown> | undefined)?.httpEventCollector} />
              {i.properties && Object.keys(i.properties).length > 0 && (
                <details className="card-details">
                  <summary>Details<span className="visually-hidden"> of {i.name}</span></summary>
                  <PropValue value={i.properties} />
                </details>
              )}
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2>At a glance</h2>
        <StatTiles className="glance" label="At a glance">
          {glance.map((t) => (
            <StatTile key={t.label} value={t.num} of={t.of} label={t.label} note={t.note} trend={t.trend} severity={t.tone} severityWord to={t.to} title={t.title} />
          ))}
        </StatTiles>
        <ExchangeStatus instances={bundle.instances} />
      </section>

      <section>
        <h2>This browser</h2>
        <BrowserUsagePanel />
        <p className="muted small">{BROWSER_USAGE_NOTE} <Link to="/help#limits">Tested sizes and limits</Link></p>
      </section>

      <FollowedPanel catalog={catalog} />

      {recent.length > 0 && (
        <section>
          <h2>Recently viewed</h2>
          <ul className="chips recent-list">
            {recent.map((e) => (
              <li key={e.id}>
                <Link to={entityPath(e.id)} className="chip" title={e.id}>
                  <span className="chip-kind">{typeLabel(e.type)}</span>{e.displayName ?? e.name}
                  {bundle.instances.length > 1 && <span className="muted small"> · {bundle.instances.find((i) => i.id === e.instance)?.name ?? e.instance}</span>}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <h2>Documentation</h2>
        <StatTiles label="Documentation">
          {coverage.map(([label, n, to, title]) => (
            <StatTile key={label} value={share(n)} label={label} note={`${n.toLocaleString()} of ${total.toLocaleString()} configured objects`} to={to} title={title} />
          ))}
        </StatTiles>
        <p className="small">
          <Link to={undescribed}>Find objects without a description</Link> ·{" "}
          <Link to="/glossary">Glossary ({(bundle.glossary ?? []).length} terms)</Link>
        </p>
      </section>

      <section>
        <h2>Object types</h2>
        {typeGroups.map(([group, types]) => (
          <div key={group} className="type-group">
            <h3>{group} <span className="muted small">{types.reduce((n, [, c]) => n + c, 0).toLocaleString()}</span></h3>
            <StatTiles compact>
              {types.map(([type, n]) => (
                <StatTile key={type} value={n.toLocaleString()} label={n === 1 ? typeLabel(type as EntityType) : pluralTypeLabel(type as EntityType)} note={OBSERVED_TYPES.has(type) ? "seen in the data" : undefined} to={searchPath({ type })} />
              ))}
            </StatTiles>
          </div>
        ))}
      </section>

      <section>
        <h2>Products</h2>
        <ul className="plain-list">
          {byProduct.map(([product, n]) => (
            <li key={product}>
              <Link to={searchPath({ product })}>{PRODUCT_LABELS[product]}</Link> — {n.toLocaleString()} objects
              {settingsByProduct.get(product) ? <span className="muted small"> (and {settingsByProduct.get(product)!.toLocaleString()} built-in settings Browse lists only when asked)</span> : null}
              {product === "soar" && soarInSplunk > 0 ? <span className="muted small"> ({(n - soarInSplunk).toLocaleString()} in SOAR, {soarInSplunk.toLocaleString()} in Splunk: the SOAR add-on and its alert action)</span> : null}
            </li>
          ))}
        </ul>
      </section>

      {changes && (
        <section>
          <h2>Changes since {new Date(changes.previousGeneratedAt).toLocaleString()} <Link className="small" to="/changes">what changed</Link></h2>
          {changes.added.length + changes.modified.length + changes.removed.length === 0 ? (
            <p className="muted">No changes.</p>
          ) : (
            <div className="rel-grid">
              <ChangeList ids={changes.added} label="Added" />
              <ChangeList ids={changes.modified} label="Modified" />
              {changes.removed.length > 0 && (
                <div>
                  <h3>Removed <span className="muted">({changes.removed.length.toLocaleString()})</span></h3>
                  <ul className="plain-list">
                    {changes.removed.slice(0, CHANGE_LIMIT).map((r) => (
                      <li key={r.id}><span className="muted rel-type">{typeLabel(r.type)}</span> {r.name}</li>
                    ))}
                    <MoreChanges n={changes.removed.length} />
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {report.length > 0 && (
        <section id="last-build">
          <h2>Last catalog build</h2>
          <LastBuild bundle={bundle} />
        </section>
      )}
    </div>
  );
}

/** On a deployment server's card: the server it takes apps from and those that take apps from it. */
function DeploymentTiers({ bundle, id }: { bundle: CatalogBundle; id: string }) {
  const { upstream, downstream } = deploymentNeighbours(wholeCatalog(bundle), id);
  if (!upstream && !downstream.length) return null;
  const link = (n: { id?: string; name: string }) =>
    n.id ? <Link key={n.id} to={searchPath({ instance: n.id })}>{n.name}</Link> : <span key={n.name}>{n.name}</span>;
  return (
    <p className="small deployment-tiers">
      {upstream && <>Upstream deployment server: {link(upstream)}<br /></>}
      {downstream.length > 0 && (
        <>Downstream deployment server{downstream.length > 1 ? "s" : ""}: {downstream.map((d, n) => <span key={d.id}>{n ? ", " : ""}{link(d)}</span>)}</>
      )}
    </p>
  );
}

/** Until someone has seen the welcome page or closed this: an invitation to it. */
function WelcomeInvite() {
  const [shown, setShown] = useState(() => !welcomeSeen());
  if (!shown) return null;
  return (
    <p className="welcome-invite">
      <span>New to Delvecat? <Link to="/welcome">Getting started</Link> shows where to look and what to try first.</span>
      <button type="button" className="link-btn" aria-label="Close the getting started invitation" onClick={() => { markWelcomeSeen(); setShown(false); }}>×</button>
    </p>
  );
}
