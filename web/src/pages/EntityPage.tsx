import { onTabKeys } from "../lib/tabKeys";
import { stageOf } from "../lib/flowGraph";
import { inDeployment } from "../lib/deploymentGraph";
import { Fragment, lazy, Suspense, useEffect, useMemo, useState } from "react";
import { useSliced } from "../lib/sliced";
import { LOOP_KIND, findLoops, loopsOf, nearDuplicates } from "../lib/graphAnalysis";
import { TierPanel } from "../components/TierPanel";
import { Link, useLocation, useParams } from "react-router-dom";
import { CopyButton } from "../components/CopyButton";
import { rememberViewed } from "../lib/recent";
import type { Entity } from "../generated/catalog";
import { AnnotationsTab } from "../components/AnnotationsTab";
import { OnboardingChecklist } from "../components/OnboardingChecklist";
import { DataModelFeeders } from "../components/DataModelFeeders";
import { DataSources } from "../components/DataSources";
import { DetectionPanel } from "../components/DetectionPanel";
import { SecurityLinksPanel } from "../components/SecurityLinksPanel";
import { DetectionExtras } from "../components/DetectionExtras";
import { DetectionValuePanel } from "../components/DetectionValuePanel";
import { OwnsPanel } from "../components/OwnsPanel";
import { IndexAccessPanel } from "../components/IndexAccessPanel";
import { IndexMetricAlerts, MetricAlertPanel } from "../components/MetricAlertPanel";
import { tenantIdOf } from "../lib/azureTenants";
import { SoarPanel } from "../components/SoarPanel";
import { isSoarObject, playbookState, productOf, STATELESS_TYPES } from "../lib/soar";
import { RBA_KEYS, RbaPanel } from "../components/RbaPanel";
import { DRILLDOWN_KEYS, DrilldownPanel } from "../components/DrilldownPanel";
import { GovernancePanel } from "../components/GovernancePanel";
import { OtherStacks } from "../components/OtherStacks";
import { PropertiesPanel } from "../components/PropertiesPanel";
import { QualityTab } from "../components/QualityTab";
import { RelationGraph } from "../components/RelationGraph";
import { SchemaTab } from "../components/SchemaTab";
import { BlastRadius, RiskBanner } from "../components/RiskPanel";
import { StackTag } from "../components/StackTag";
import { UsagePanel } from "../components/UsagePanel";
import { IndexKeyFacts, StoragePanel } from "../components/StoragePanel";
import { indexReadCost } from "../lib/searchCost";
import { IndexTimePanel } from "../components/IndexTimePanel";
import { isDetection } from "../lib/coverage";
import { AnnotationChips, TypeBadge } from "../components/EntityBits";
import { FieldPanel, SearchFieldsTab } from "../components/FieldLineage";
import { FieldsTab, fieldsCount } from "../components/FieldsTab";
import { HostInputs } from "../components/HostInputs";
import { HostSourcetypes } from "../components/HostSourcetypes";
import { LookupFieldsTab } from "../components/LookupFieldsTab";
import { DataModelTab, DatasetCrumbs, DatasetTab } from "../components/DataModelTab";
import { ClampText } from "../components/ClampText";
import { MiddleText } from "../components/MiddleText";
import { RawJson } from "../components/RawJson";
import { DataModelSummary } from "../components/DataModelSummary";
import { CommandList } from "../components/CommandList";
import { CapabilityPanel } from "../components/CapabilityPanel";
import { DiffTable } from "../components/DiffTable";
import { LazyDetails } from "../components/LazyDetails";
import { objectHistory } from "../lib/changes";
import { lookupColumns } from "../lib/lookups";
import { LineageTab, UsedBy } from "../components/LineageTab";
import { SplunkbasePanel } from "../components/SplunkbasePanel";
import { useFlow } from "../lib/useFlow";
import { effectiveDescription } from "../lib/annotate";
import { PropContext, PropValue } from "../components/PropValue";
import { DeployedBy } from "../components/DeployedBy";
import { WorkloadPanel } from "../components/WorkloadPanel";
import { MltkModelPanel, SearchModels } from "../components/MltkModelPanel";
import { rsyslogOwnKeys } from "../lib/rsyslogKeys";
import { SectionNav } from "../components/SectionNav";
import { SplCode } from "../components/SplCode";
import { propLabel, SHOWN_ELSEWHERE } from "../lib/propertyFormat";
import { useCatalog, useCatalogState } from "../lib/CatalogContext";
import { SearchRolesPanel } from "../components/SearchRolesPanel";
import type { Catalog } from "../lib/catalog";
import { wholeCatalog } from "../lib/stacks";
import { measuredAt } from "../lib/health";
import { plural, PRODUCT_LABELS, typeLabel } from "../lib/labels";
import { relationGroups, type RelationGroup } from "../lib/relations";
import { entityPath, searchPath } from "../lib/routes";
import { sameMachine } from "../lib/sameMachine";
import { serverKeyOf } from "../lib/servers";
import { safeHref } from "../lib/safeHref";
import { useHistoryParams } from "../lib/urlState";
import { FollowButton } from "../components/FollowButton";

/** Objects that are (a role of) a machine, with a row on the Servers page. */
const MACHINE_TYPES = new Set(["host", "forwarder", "deploymentClient", "streamForwarder", "splunkServer", "platform"]);

/** Properties shown as code blocks rather than in the property table. */
const SPL_KEYS = new Set(["search", "definition", "srchFilter"]);
// Index settings the Storage and retention section already shows.
const STORAGE_KEYS = new Set([
  "retentionDays", "maxTotalDataSizeMB", "maxGlobalDataSizeMB", "maxGlobalRawDataSizeMB", "frozenTimePeriodInSecs", "frozenAction",
  "homePath", "coldPath", "thawedPath", "coldToFrozenDir", "coldToFrozenScript", "remotePath", "maxDataSize",
]);
// The rsyslog panels and the rsyslog parser they run load only on rsyslog pages.
const RsyslogConfigPanel = lazy(() => import("../components/RsyslogPanel").then((m) => ({ default: m.RsyslogConfigPanel })));
// The same for the Ingest Processor pipeline panel (and the pipeline parser it reads).
const PipelineDetailPanel = lazy(() => import("../components/PipelineDetailPanel").then((m) => ({ default: m.PipelineDetailPanel })));
const RsyslogDestinationPanel = lazy(() => import("../components/RsyslogPanel").then((m) => ({ default: m.RsyslogDestinationPanel })));

const CODE: Record<string, string> = {
  search: "SPL",
  definition: "Definition",
  expression: "Eval expression",
  REGEX: "Regex",
  srchFilter: "Search filter",
  linkUri: "Link URI",
  query: "SQL",
  resourceGraphQuery: "Azure Resource Graph query (KQL)",
};

const GROUP_LIMIT = 25;

function Group({ group }: { group: RelationGroup }) {
  const [all, setAll] = useState(false);
  const shown = all ? group.entities : group.entities.slice(0, GROUP_LIMIT);
  return (
    <div className="rel-group">
      <h3>
        {group.label} <span className="muted">({group.entities.length})</span>
      </h3>
      <ul className="plain-list">
        {shown.map((e) => (
          <li key={e.id}>
            <span className="muted rel-type">{typeLabel(e.type)}</span>{" "}
            <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link>
            {e.app && <span className="muted"> · {e.app}</span>}
          </li>
        ))}
      </ul>
      {group.entities.length > GROUP_LIMIT && (
        <button type="button" className="btn btn-small" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${group.entities.length}`}
        </button>
      )}
    </div>
  );
}

/** An id not in the catalog the pages see: with one stack chosen in the header, it may be
 * another stack's object (a link from that stack's page, a tier, a bookmark). */
export function NotFound({ catalog, id }: { catalog: Catalog; id: string }) {
  const { setScope } = useCatalogState();
  const whole = wholeCatalog(catalog.bundle);
  const there = whole === catalog.bundle ? undefined : whole.entities.find((e) => e.id === id);
  if (there) {
    const name = (i: string) => whole.instances.find((x) => x.id === i)?.name ?? i;
    return (
      <div className="stack">
        <h1>On another stack</h1>
        <p>
          {typeLabel(there.type)} <strong>{there.displayName ?? there.name}</strong> is on the stack {name(there.instance)},
          and only the stack {name(catalog.bundle.instances[0]?.id ?? "")} is shown.
        </p>
        <p>
          <button type="button" className="btn" onClick={() => setScope(there.instance)}>Show {name(there.instance)}</button>{" "}
          <button type="button" className="btn" onClick={() => setScope("")}>Show every stack</button>
        </p>
      </div>
    );
  }
  return (
    <div className="stack">
      <h1>Not found</h1>
      <p>No object with id <code>{id}</code> is in this bundle.</p>
    </div>
  );
}

type Tab = "overview" | "fields" | "fieldsUsed" | "quality" | "lineage" | "relationships" | "annotations" | "raw";

export function EntityPage() {
  // The route is /entity/* (a splat), so an id pasted with a raw "/" in it opens too.
  // A route naming the part "id" (as the tests do) still works.
  const { "*": splat, id: named } = useParams();
  const id = splat ?? named ?? "";
  const [params, setSearchParams] = useHistoryParams();
  const { catalog } = useCatalog();
  const entity = catalog.byId.get(id);

  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from;
  // Tabs and views change the query, not the page: keep the way back to the results.
  const setParams = (next: URLSearchParams, options?: { replace?: boolean }) =>
    setSearchParams(next, { ...options, state: location.state });
  useEffect(() => { if (entity) rememberViewed(entity.id); }, [entity]);
  // Worked out once per object (not on each render): the relationships, how many fields the
  // Fields tab lists (counted, the table itself is built on that tab) and the change history.
  const groups = useMemo(() => (entity ? relationGroups(catalog, entity.id) : []), [catalog, entity]);
  const fieldRows = useMemo(() => (entity ? fieldsCount(catalog, entity) : 0), [catalog, entity]);
  const history = useMemo(() => (entity ? objectHistory(catalog, entity.id) : []), [catalog, entity]);
  // The lineage index is built in the background (seconds on the largest catalogs): until it
  // is ready the Lineage tab shows for objects with lineage of their own, or when asked for.
  const flow = useFlow(catalog);

  if (!entity) return <NotFound catalog={catalog} id={id} />;

  const { observed, ...props } = (entity.properties ?? {}) as Record<string, unknown>;
  // A Microsoft add-on input's Resource Graph query shows as code, apart from its other settings.
  const ms = props.microsoft as Record<string, unknown> | undefined;
  if (ms && typeof ms.resourceGraphQuery === "string") {
    const { resourceGraphQuery, ...others } = ms;
    props.microsoft = others;
    props.resourceGraphQuery = resourceGraphQuery;
  }
  const code = Object.entries(props).filter(([k, v]) => k in CODE && typeof v === "string" && v);
  const DETECTION_KEYS = new Set(["mitreAttack", "killChainPhases", "analyticStories", "securityDomain", "severity", "dataModels", "detectionType", "outputType", "detectionVersion", "parentVersion", "detectionId", "findingRules"]);
  // Shown in their own section (EmailRecipients).
  const OWN_SECTION = new Set(["alertRecipients", "defaultRecipients", "sender", "pivot", "storage", "indexTime", "appliesTo", "createdBy", "capabilities", "importedCapabilities", "deploymentServerInstance", "receivedFrom", "movedTo", "splunkServerOf", "ambiguousMachineName", "machineGroupTooLarge", "splunkbase", "splunkbaseCatalog", "pipelineDetail", "metadataChanges", "dataset", "keyIndicator", "swimLanes"]);
  const shownInStorage = entity.type === "index" && !!props.storage;
  const ownPanel = rsyslogOwnKeys(entity.type);
  const hiddenHere = SHOWN_ELSEWHERE[entity.type];
  const rest = Object.entries(props).filter(
    ([k]) => !(k in CODE) && !OWN_SECTION.has(k) && !hiddenHere?.has(k) && !ownPanel?.has(k) && !(isDetection(entity) && DETECTION_KEYS.has(k)) && !((props.createsRisk === true || props.rbaRole != null) && RBA_KEYS.has(k)) && !DRILLDOWN_KEYS.has(k) && !(shownInStorage && STORAGE_KEYS.has(k)),
  ).map(([k, v]): [string, unknown] => (entity.type === "sourcetype" && k === "parsing" ? [k, withUnsetTimeSettings(v)] : [k, v]));
  const relCount = groups.reduce((n, g) => n + g.entities.length, 0);
  const requested = params.get("tab") as Tab | null;
  const lineage = Boolean(entity.lineage) || (flow ? Boolean(flow.up.count(entity.id) || flow.down.count(entity.id)) : requested === "lineage");
  const description = effectiveDescription(entity);
  const ownerUser = entity.owner ? catalog.byId.get(`${entity.instance}:user:${entity.owner}`) : undefined;
  const instance = catalog.bundle.instances.find((i) => i.id === entity.instance);
  const a = entity.annotations;

  const tabs: [Tab, string][] = [
    ["overview", "Overview"],
    ...(fieldRows ? [["fields", entity.type === "dataModel" ? `Datasets (${fieldRows})` : `Fields (${fieldRows})`] as [Tab, string]] : []),
    ...(entity.quality
      ? [["quality", entity.quality.failed ? `Data quality ✕ ${entity.quality.failed}` : "Data quality"] as [Tab, string]]
      : []),
    ...(entity.lineage?.fields && entity.type !== "field"
      ? [["fieldsUsed", `Fields used (${entity.lineage.fields.used.length})`] as [Tab, string]]
      : []),
    ...(lineage
      ? [["lineage", entity.lineage?.unresolved?.length ? "Lineage ⚠" : "Lineage"] as [Tab, string]]
      : []),
    ["relationships", `Relationships (${relCount})`],
    ["annotations", "Annotations"],
    ["raw", "Raw"],
  ];
  const relView = params.get("view") === "list" ? "list" : "graph";
  const tab: Tab = tabs.some(([t]) => t === requested) ? requested! : "overview";
  const selectTab = (t: Tab) => {
    const next = new URLSearchParams(params);
    next.delete("focus");
    if (t === "overview") next.delete("tab");
    else next.set("tab", t);
    setParams(next);
  };

  return (
    <div className="stack">
      <div className="entity-header">
        {from && <p className="small back-link"><Link to={from}>← Back to results</Link></p>}
        <TypeBadge entity={entity} />
        {catalog.bundle.instances.length > 1 && (
          <Link to={searchPath({ instance: entity.instance })} className="instance-badge" title="The stack (instance) this object is on">
            {instance?.name ?? entity.instance}
          </Link>
        )}
        {entity.health && entity.health.status !== "ok" && (() => {
          const n = entity.health.checks.filter((c) => c.status !== "ok").length;
          return (
            <button type="button" className="health-pill" title="Go to Usage and health"
              onClick={() => {
                selectTab("overview");
                // The overview renders first, then its section is there to go to.
                let tries = 0;
                const go = () => {
                  const h = [...document.querySelectorAll<HTMLElement>("section > h2")].find((x) => x.textContent?.startsWith("Usage and health"));
                  if (!h) { if (++tries < 30) requestAnimationFrame(go); return; }
                  h.scrollIntoView({ block: "start" });
                  if (!h.hasAttribute("tabindex")) h.setAttribute("tabindex", "-1");
                  h.focus({ preventScroll: true });
                };
                requestAnimationFrame(go);
              }}>
              <span className={`status-label status-${entity.health.status}`}>
                {entity.health.status === "critical" ? "✕ Critical" : "! Warning"}
                {n > 1 && <span className="pill-more"> · {n} problems</span>}
              </span>
            </button>
          );
        })()}
        <h1 className={`entity-title${entity.type === "adhocSearch" ? " spl-title" : ""}`}>{entity.displayName ?? entity.name}</h1>
        {entity.type === "dataModelDataset" ? <DatasetCrumbs catalog={catalog} entity={entity} />
          : entity.displayName && entity.displayName !== entity.name && (
          <ClampText lines={2} className="muted"><code>{entity.name}</code></ClampText>
        )}
        <p className="fqn"><MiddleText text={entity.id} /></p>
        {/* Two groups (R-46): copying, and the views this object opens in, each named by the view. */}
        <div className="object-actions">
          <div className="action-group" role="group" aria-label="Copy">
            <span className="action-group-label">Copy</span>
            <CopyButton text={entity.id} label="Id" className="btn btn-small" />
            <CopyButton text={window.location.href} label="Link" className="btn btn-small" />
          </div>
          <div className="action-group" role="group" aria-label="Follow">
            <span className="action-group-label">Watch</span>
            <FollowButton id={entity.id} what="object" />
          </div>
          <div className="action-group" role="group" aria-label="Open in">
            <span className="action-group-label">Open in</span>
            <Link className="btn btn-small" to={`/graph?start=${encodeURIComponent(entity.id)}`} title="Every link of this object, on the Object graph page">Object graph</Link>
            {/* Part of the data flow: open the graph blooming from it. */}
            {stageOf(entity) && <Link className="btn btn-small" to={`/dataflow?view=graph&start=${encodeURIComponent(entity.id)}`} title="Its place from collection to use, on the Data flow page">Data flow graph</Link>}
            {inDeployment(entity) && <Link className="btn btn-small" to={`/deployment?view=graph&start=${encodeURIComponent(entity.id)}`} title="Deployment servers, classes, apps and clients">Deployment graph</Link>}
            {MACHINE_TYPES.has(entity.type) && (() => {
              const key = serverKeyOf(catalog, entity.id);
              return key ? <Link className="btn btn-small" to={`/servers?sel=${encodeURIComponent(key)}`} title="The machine's row on the Servers page: all its roles, version, data and findings">Servers</Link> : null;
            })()}
            {/* A tenant, or a Microsoft add-on input: its key logs on the Microsoft page, same stack. */}
            {msPageOf(entity) && (
              <Link className="btn btn-small" to={msPageOf(entity)!} title="Which key Microsoft cloud logs reach Splunk, and what is wrong">Microsoft cloud logs</Link>
            )}
            {entity.type === "index" && <Link className="btn btn-small" to={`/datasize?in=${encodeURIComponent(entity.id)}${entity.name.startsWith("_") ? "&internal=1" : ""}`}>Data size</Link>}
          </div>
        </div>
        <SameMachineLine entity={entity} />
        <DependencyNotes entity={entity} />
        {description ? (
          <ClampText lines={4} as="p" className="lede" label="the whole description">{description}</ClampText>
        ) : (
          <p className="muted">
            No description.{" "}
            <button type="button" className="link-btn" onClick={() => selectTab("annotations")}>Add one</button>
          </p>
        )}
        {a?.description && entity.description && a.description !== entity.description && (
          <p className="muted small">In Splunk: {entity.description}</p>
        )}
        <AnnotationChips entity={entity} />
      </div>

      <RiskBanner catalog={catalog} entity={entity} />
      <TierPanel catalog={catalog} entity={entity} />

      <div className="tabs" role="tablist" aria-label="Object details" onKeyDown={onTabKeys}>
        {tabs.map(([t, label]) => (
          <button key={t} type="button" role="tab" aria-selected={tab === t} id={`tab-${t}`} aria-controls="entity-tabpanel"
            tabIndex={tab === t ? 0 : -1}
            className={`tab${tab === t ? " tab-active" : ""}`} onClick={() => selectTab(t)}>
            {label}
          </button>
        ))}
      </div>

      {/* Keyed by the object: what is open or shown in full starts afresh on another one. */}
      <div role="tabpanel" id="entity-tabpanel" aria-labelledby={`tab-${tab}`} key={entity.id}>
      {tab === "overview" && (
        <PropContext.Provider value={{ catalog, entity }}>
        <SectionNav deps={entity.id} />
        <div className="stack" data-sections="">
          {entity.type === "index" && (() => {
            let sourcetypes = 0, hosts = 0;
            catalog.eachEdgeOfType(entity.id, false, "feeds", (_x, o) => { if (o?.type === "sourcetype") sourcetypes++; else if (o?.type === "host") hosts++; });
            return <div className="index-key-facts"><IndexKeyFacts entity={entity} sourcetypes={sourcetypes} hosts={hosts} readCost={indexReadCost(catalog, entity.id)} /></div>;
          })()}
          <dl className="facts">
            <dt>Product</dt>
            <dd><Link to={searchPath({ product: productOf(entity) })}>{PRODUCT_LABELS[productOf(entity)]}</Link></dd>
            <dt>Instance</dt><dd>{instance?.name ?? entity.instance}</dd>
            {entity.app && (<><dt>App</dt><dd><Link to={searchPath({ app: entity.app })}>{entity.app}</Link></dd></>)}
            {entity.owner && (
              <><dt>Splunk owner</dt><dd>{ownerUser ? <Link to={entityPath(ownerUser.id)}>{entity.owner}</Link> : entity.owner}</dd></>
            )}
            {entity.sharing && (<><dt>Sharing</dt><dd>{entity.sharing}</dd></>)}
            {entity.type === "soarPlaybook" ? (playbookState(entity) && (
              <><dt>Status</dt><dd>{playbookState(entity)}{playbookState(entity) === "Inactive" && (entity.properties as { playbookType?: unknown } | undefined)?.playbookType === "input" && <span className="muted small"> · an input playbook runs when another playbook calls it, active or not</span>}</dd></>
            )) : !STATELESS_TYPES.has(entity.type) && <><dt>Status</dt><dd>{entity.disabled ? "Disabled" : "Enabled"}</dd></>}
            {entity.updatedAt && (<><dt>{isSoarObject(entity) ? "Updated in SOAR" : "Updated in Splunk"}</dt><dd>{new Date(entity.updatedAt).toLocaleString()}</dd></>)}
            {entity.version !== undefined && (
              <>
                <dt>Catalog version</dt>
                <dd>
                  v{entity.version}
                  {entity.firstSeenAt && <span className="muted"> · first seen {new Date(entity.firstSeenAt).toLocaleDateString()}</span>}
                </dd>
              </>
            )}
          </dl>

          {/* A field has its own, fuller Used by table further down (FieldPanel). */}
          {entity.type !== "field" && <UsedBy catalog={catalog} entity={entity} onShow={(tab) => {
            const next = new URLSearchParams(params);
            next.set("tab", tab);
            if (tab === "lineage") next.set("focus", "impact");
            setParams(next);
          }} />}

          {entity.type === "input" && <DeployedBy catalog={catalog} entity={entity} />}
          <WorkloadPanel catalog={catalog} entity={entity} />
          <MltkModelPanel catalog={catalog} entity={entity} />
          <SearchModels catalog={catalog} entity={entity} />
          {(entity.type === "rsyslogConfig" || entity.type === "rsyslogDestination") && (
            <Suspense fallback={<p className="muted" role="status">Loading the rsyslog panel…</p>}>
              {entity.type === "rsyslogConfig" ? <RsyslogConfigPanel catalog={catalog} entity={entity} /> : <RsyslogDestinationPanel catalog={catalog} entity={entity} />}
            </Suspense>
          )}

          <SplunkbasePanel entity={entity} />

          {isDetection(entity) && <DetectionPanel catalog={catalog} entity={entity} />}
          <SecurityLinksPanel catalog={catalog} entity={entity} />
          <DetectionExtras catalog={catalog} entity={entity} />
          <DetectionValuePanel catalog={catalog} entity={entity} />
          {entity.type === "user" && <OwnsPanel catalog={catalog} entity={entity} />}
          <SoarPanel catalog={catalog} entity={entity} />
          <DataModelFeeders catalog={catalog} entity={entity} />
          <OnboardingChecklist catalog={catalog} entity={entity} />

          <RbaPanel catalog={catalog} entity={entity} />

          <DrilldownPanel catalog={catalog} entity={entity} />

          <FieldPanel catalog={catalog} entity={entity} />

          <MetricAlertPanel catalog={catalog} entity={entity} />

          <PropertiesPanel catalog={catalog} entity={entity} />

          <OtherStacks catalog={catalog} entity={entity} />

          <GovernancePanel catalog={catalog} entity={entity} />
          {entity.type === "index" && <IndexAccessPanel catalog={catalog} entity={entity} />}
          {entity.type === "index" && <IndexMetricAlerts catalog={catalog} entity={entity} />}

          <UsagePanel entity={entity} />
          {entity.type === "index" && <StoragePanel entity={entity} />}
          {(entity.type === "sourcetype" || entity.type === "transform") && <IndexTimePanel entity={entity} />}

          <BlastRadius catalog={catalog} entity={entity} />

          {(entity.type === "index" || entity.type === "sourcetype") && (
            <DataSources catalog={catalog} entity={entity} />
          )}

          {a?.links?.length ? (
            <section>
              <h2>Links</h2>
              <ul className="plain-list">
                {a.links.map((l) => (
                  <li key={l.url}><a href={safeHref(l.url)} target="_blank" rel="noreferrer">{l.title ?? l.url}</a></li>
                ))}
              </ul>
            </section>
          ) : null}

          {(() => {
            if (!history.length) return null;
            const [latest, ...earlier] = history;
            const isLatest = latest.generatedAt === catalog.bundle.generatedAt;
            return (
              <section>
                <h2>{isLatest ? "Changed in the last build" : "Change history"}</h2>
                {isLatest && latest.rows.length > 0 && <DiffTable rows={latest.rows} />}
                {isLatest && latest.kind === "added" && <p className="small">New in the last build.</p>}
                {(isLatest ? earlier : history).length > 0 && (
                  <>
                    <p className="small">{isLatest ? "Earlier: " : ""}{plural((isLatest ? earlier : history).length, "change")} in the builds kept.</p>
                    <ul className="plain-list small">
                      {(isLatest ? earlier : history).map((h) => (
                        <li key={h.generatedAt}>
                          {h.rows.length ? (
                            <LazyDetails summary={<>{new Date(h.generatedAt).toLocaleString()} · {h.kind} · {h.rows.map((r) => r.key.replace(/^properties\./, "")).slice(0, 4).join(", ")}</>}>
                              {() => <DiffTable rows={h.rows} />}
                            </LazyDetails>
                          ) : <>{new Date(h.generatedAt).toLocaleString()} · {h.kind}</>}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
                <p className="muted small"><Link to="/changes">All changes</Link></p>
              </section>
            );
          })()}

          {code.map(([k, v]) => (
            <section key={k}>
              <h2>{CODE[k]}</h2>
              {SPL_KEYS.has(k) && (k !== "definition" || entity.type === "macro" || entity.type === "eventtype")
                ? <SplCode text={v as string} catalog={catalog} entity={entity} />
                : <pre className="code">{v as string}</pre>}
            </section>
          ))}
          {entity.type === "dmPipeline" && (
            <Suspense fallback={<p className="muted" role="status">Loading the pipeline…</p>}>
              <PipelineDetailPanel catalog={catalog} entity={entity} />
            </Suspense>
          )}
          <CommandList catalog={catalog} entity={entity} />
          <CapabilityPanel catalog={catalog} entity={entity} />
          {Array.isArray(props.createdBy) && (
            <section>
              <h2>Created by</h2>
              <p className="muted small">This lookup does not exist as a file yet: these searches create it with <code>outputlookup</code> when they run.</p>
              <ul className="plain-list">
                {(props.createdBy as string[]).map((id) => {
                  const s = catalog.byId.get(id);
                  return <li key={id}>{s ? <Link to={entityPath(id)}>{s.displayName ?? s.name}</Link> : <code>{id}</code>}</li>;
                })}
              </ul>
            </section>
          )}

          <SearchRolesPanel entity={entity} />
          {!!props.pivot && <PivotSource entity={entity} pivot={props.pivot as { dataModel: string; dataset: string }} />}
          <EmailRecipients recipients={props.alertRecipients} />
          {/* The email alert action's defaults, for searches that set none. */}
          {!!(props.defaultRecipients || props.sender) && (
            <EmailRecipients
              title="Default email recipients"
              recipients={{ ...(props.defaultRecipients as object), from: props.sender }}
            />
          )}
          {entity.type === "dataModel" && <DataModelSummary entity={entity} onOpen={() => selectTab("fields")} />}
          {rest.length > 0 && (
            <section>
              <h2>Properties</h2>
              <dl className="facts">
                {rest.map(([k, v]) => (
                  <div key={k} className="fact-pair"><dt title={k}>{propLabel(k)}</dt><dd><PropValue value={v} name={k} /></dd></div>
                ))}
              </dl>
            </section>
          )}

          <HostSourcetypes catalog={catalog} entity={entity} onAll={() => selectTab("relationships")} />
          <HostInputs catalog={catalog} entity={entity} />

          {observed !== undefined && (
            <section>
              <h2>Observed</h2>
              <p className="muted small">Measured {new Date(measuredAt(catalog.bundle, entity.instance)).toLocaleString()}; ages are counted from the build, with the age then in brackets when the two are a day or more apart.</p>
              <PropValue value={Object.fromEntries(Object.entries((observed ?? {}) as Record<string, unknown>)
            .filter(([k]) => k !== "dailyEvents"))} />
            </section>
          )}
        </div>
        </PropContext.Provider>
      )}

      {/* Keyed: its filter starts afresh on another object (a similar schema). */}
      {tab === "fields" && (entity.type === "sourcetype" ? <SchemaTab key={entity.id} catalog={catalog} entity={entity} />
        : (entity.type === "lookup" || entity.type === "kvCollection") && lookupColumns(entity).length ? <LookupFieldsTab key={entity.id} catalog={catalog} entity={entity} />
        : entity.type === "dataModel" ? <DataModelTab key={entity.id} catalog={catalog} entity={entity} />
        : entity.type === "dataModelDataset" ? <DatasetTab key={entity.id} catalog={catalog} entity={entity} />
        : <FieldsTab key={entity.id} catalog={catalog} entity={entity} />)}

      {tab === "fieldsUsed" && <SearchFieldsTab catalog={catalog} entity={entity} />}

      {tab === "quality" && <QualityTab entity={entity} />}

      {/* Its own state for each object (and for Show impact): depths and filters start afresh. */}
      {tab === "lineage" && <LineageTab key={`${entity.id}|${params.get("focus") ?? ""}`} catalog={catalog} entity={entity} />}

      {tab === "relationships" && (
        groups.length === 0 ? (
          <p className="muted">No relationships found.</p>
        ) : (
          <div className="stack">
            <div className="view-switch" role="group" aria-label="Relationships view">
              {(["graph", "list"] as const).map((v) => (
                <button key={v} type="button" className={`btn btn-small${relView === v ? " btn-selected" : ""}`} aria-pressed={relView === v}
                  onClick={() => { const next = new URLSearchParams(params); next.set("view", v); setParams(next); }}>
                  {v === "graph" ? "Graph" : "List"}
                </button>
              ))}
            </div>
            {relView === "graph" ? (
              <RelationGraph catalog={catalog} entity={entity} groups={groups}
                onShowList={() => { const next = new URLSearchParams(params); next.set("view", "list"); setParams(next); }} />
            ) : (
              <div className="rel-grid">
                {groups.map((g) => <Group key={`${g.direction}:${g.edgeType}`} group={g} />)}
              </div>
            )}
          </div>
        )
      )}

      {tab === "annotations" && <AnnotationsTab entity={entity} source={catalog.bundle.annotationSource} />}

      {tab === "raw" && <RawJson entity={entity} />}
      </div>
    </div>
  );
}

/** Who an email alert action writes to. A $token$ is filled in when the alert fires. */
/** A report made in Pivot: the data model and dataset it pivots on. */
function PivotSource({ entity, pivot }: { entity: Entity; pivot: { dataModel: string; dataset: string } }) {
  const { catalog } = useCatalog();
  const model = catalog.findOne(entity.instance, "dataModel", pivot.dataModel);
  return (
    <section>
      <h2>Pivot</h2>
      <p>
        Built in Pivot on data model{" "}
        {model ? <Link to={entityPath(model.id)}>{model.displayName ?? model.name}</Link> : <code>{pivot.dataModel}</code>}
        , dataset <code>{pivot.dataset}</code>.
      </p>
    </section>
  );
}

function EmailRecipients({ recipients, title = "Email recipients" }: { recipients: unknown; title?: string }) {
  if (!recipients || typeof recipients !== "object") return null;
  const r = recipients as { to?: string[]; cc?: string[]; bcc?: string[]; from?: string };
  const rows: [string, string[]][] = [
    ["To", r.to ?? []],
    ["Cc", r.cc ?? []],
    ["Bcc", r.bcc ?? []],
    ["From", r.from ? [r.from] : []],
  ];
  const shown = rows.filter(([, v]) => v.length);
  if (!shown.length) return null;
  const isToken = (a: string) => a.startsWith("$") && a.endsWith("$");
  return (
    <section>
      <h2>{title}</h2>
      <dl className="facts">
        {shown.map(([k, v]) => (
          <div key={k} className="fact-pair">
            <dt>{k}</dt>
            <dd>
              {v.map((a, i) => (
                <span key={a}>
                  {i > 0 && ", "}
                  {isToken(a) ? (
                    <span title="Filled in when the alert fires">
                      <code>{a}</code> <span className="muted small">(from the results)</span>
                    </span>
                  ) : !a.includes("@") ? (
                    <span title="Splunk adds the server's host name">{a}</span>
                  ) : (
                    <Link to={searchPath({ q: a })} title="Other alerts that email this address">{a}</Link>
                  )}
                </span>
              ))}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/** The time and line-breaking settings a sourcetype's timestamp warnings depend on: the build
 * reads them all from props.conf, so one it does not list is not set (Splunk's default holds). */
const TIME_SETTINGS = ["TZ", "TIME_PREFIX", "TIME_FORMAT", "LINE_BREAKER"];
function withUnsetTimeSettings(v: unknown): unknown {
  if (!v || typeof v !== "object" || Array.isArray(v)) return v;
  const out: Record<string, unknown> = { ...(v as Record<string, unknown>) };
  for (const k of TIME_SETTINGS) if (!(k in out)) out[k] = "not set (Splunk default)";
  return out;
}

/** The other objects that are this machine (a host, its forwarder, its deployment client,
 * a Splunk server's own name), matched by name. */
function SameMachineLine({ entity }: { entity: Entity }) {
  const { catalog } = useCatalog();
  const same = sameMachine(catalog, entity);
  if (same.ambiguous) {
    return (
      <p className="same-machine small">
        <strong>Same machine:</strong> <span className="muted">not linked: {same.ambiguous.names.toLocaleString()} machines in different domains are called {same.ambiguous.short}, and this name could be any of them.</span>
      </p>
    );
  }
  if (same.tooMany) {
    return (
      <p className="same-machine small">
        <strong>Same machine:</strong> <span className="muted">not linked: {same.tooMany.toLocaleString()} objects in this catalog have this name, more than one machine's roles, so none of them is linked by name.</span>
      </p>
    );
  }
  if (!same.objects.length && !same.servers.length) return null;
  const MAX = 10;
  // Server classes the machine's deployment client belongs to (deployment servers on any stack).
  const classes = [entity, ...same.objects]
    .filter((o) => o.type === "deploymentClient")
    .flatMap((o) => catalog.edgesFrom(o.id).filter((x) => x.type === "memberOf").map((x) => catalog.byId.get(x.to)))
    .filter((o, i, all): o is Entity => !!o && o.type === "serverClass" && all.findIndex((y) => y?.id === o.id) === i);
  const items = [
    ...same.objects.slice(0, MAX).map((o) => <Link key={o.id} to={entityPath(o.id)}><span className="muted">{typeLabel(o.type)}</span> {o.displayName ?? o.name}<StackTag instance={o.instance} /></Link>),
    ...same.servers.map((i) => <Link key={`i:${i.id}`} to={searchPath({ instance: i.id })}><span className="muted">Splunk server</span> {i.name ?? i.id}</Link>),
  ];
  return (
    <p className="same-machine small">
      <strong>Same machine:</strong>{" "}
      {items.map((x, k) => <span key={k}>{k > 0 && " · "}{x}</span>)}
      {same.objects.length > MAX && <span className="muted"> · and {(same.objects.length - MAX).toLocaleString()} more</span>}
      {" "}<span className="muted" title="Splunk does not say these are one machine; their names match (regardless of case, full or short name).">(matched by name)</span>
      {classes.length > 0 && (
        <><br /><strong>Server classes:</strong>{" "}
          {classes.map((c, k) => <span key={c.id}>{k > 0 && " · "}<Link to={entityPath(c.id)}>{c.name}</Link><StackTag instance={c.instance} /></span>)}
        </>
      )}
    </p>
  );
}

/** Where an object shows on the Microsoft cloud logs page, on its own stack: a tenant its key
 * logs, a Microsoft input its rows, event hubs and diagnostic settings the Event hubs tab, a
 * subscription the subscriptions tab. */
function msPageOf(e: Entity): string | undefined {
  const at = `/microsoft-coverage?stack=${encodeURIComponent(e.instance)}`;
  if (e.type === "azureTenant") return `${at}&tenant=${encodeURIComponent(tenantIdOf(e) ?? "")}`;
  if (e.type === "input" && (e.properties as { microsoft?: unknown } | undefined)?.microsoft) return `${at}&input=${encodeURIComponent(e.id)}${/^mscs_azure_event_hub:\/\//.test(e.name) ? "&view=hubs" : ""}`;
  if (e.type === "azureEventHub" || e.type === "azureDiagnosticSetting" || e.type === "azureDiagnosticCategory") return `${at}&view=hubs`;
  if (e.type === "azureSubscription") return `${at}&view=subscriptions`;
  return undefined;
}

/** Whether the object is in a loop, or a near copy of other searches (Dependency analysis). */
const SEARCH_TYPES = new Set(["savedSearch", "correlationSearch"]);
/** Where searches keep what they write. */
const STORE_TYPES = new Set(["index", "lookup", "kvCollection"]);

function DependencyNotes({ entity }: { entity: Entity }) {
  const { catalog } = useCatalog();
  const loops = useSliced(() => findLoops(catalog), [catalog]);
  const searchy = SEARCH_TYPES.has(entity.type);
  const dups = useSliced(function* () { return searchy ? yield* nearDuplicates(catalog) : []; }, [catalog, searchy]);
  const mine = loops ? loopsOf(loops, entity.id) : [];
  const copies = dups?.find((g) => g.members.some((e) => e.id === entity.id));
  if (!mine.length && !copies) return null;
  return (
    <>
      {mine.map((l) => {
        const k = LOOP_KIND[l.kind];
        const others = l.members.filter((e) => e.id !== entity.id);
        return (
          <p key={l.members.map((e) => e.id).join("|")} className={k.tone === "info" ? "small muted dep-note" : "notice small"}>
            {/* A store in a loop of searches reading what they write: say who, not "a loop". */}
            {(l.kind === "sharedStore" || l.kind === "selfUpdating") && STORE_TYPES.has(entity.type)
              ? <><strong>Read and written by</strong>{" "}</>
              : <><strong>{l.size === 1 ? "Refers to itself" : `In a loop of ${l.size}`}</strong> ({k.label.toLowerCase()}){others.length > 0 && " with "}</>}
            {others.length > 0 && <>{others.slice(0, 3).map((e, i) => <Fragment key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></Fragment>)}{others.length > 3 && ` and ${l.size - 1 - 3} more`}</>}{l.kind === "selfUpdating" && STORE_TYPES.has(entity.type) ? " (usually a tracker kept up to date on purpose)" : ""}.{" "}
            <Link to={k.tone === "info" ? "/dependencies?info=1" : "/dependencies"}>All loops</Link>
          </p>
        );
      })}
      {copies && (
        <p className="small muted dep-note">
          <strong>{copies.identical ? "Same SPL as" : `SPL ${Math.floor(copies.similarity * 100)}% alike to`}</strong>{" "}
          {copies.members.filter((e) => e.id !== entity.id).slice(0, 3).map((e, i) => <Fragment key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></Fragment>)}
          {copies.members.length > 4 && ` and ${copies.members.length - 4} more`}: a candidate to merge, if their schedules and time ranges agree.{" "}
          <Link to="/dependencies?view=duplicates">All near-duplicates</Link>
        </p>
      )}
    </>
  );
}
