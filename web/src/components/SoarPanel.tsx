import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { isDetection } from "../lib/coverage";
import { typeLabel } from "../lib/labels";
import { relative } from "../lib/propertyFormat";
import { entityPath, searchPath } from "../lib/routes";
import { assetState, assetUsers, labelSenders, playbookRuns, resolveSoarRef, soarDestination } from "../lib/soar";
import { fmtWindow } from "./HecSummary";
import { PagedList } from "./PagedList";
import { StackTag } from "./StackTag";
import { StatTile, StatTiles } from "./StatTile";

const name = (e: Entity) => e.displayName ?? e.name;

function Item({ e }: { e: Entity }) {
  return (
    <li>
      {!isDetection(e) && <span className="muted rel-type">{typeLabel(e.type)} </span>}
      <Link to={entityPath(e.id)}>{name(e)}</Link><StackTag instance={e.instance} />
      {e.disabled && <span className="muted small"> (disabled)</span>}
    </li>
  );
}

/** A time with its age from the build (as property values show it). */
function When({ catalog, iso }: { catalog: Catalog; iso: string }) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return <>{iso}</>;
  return <time dateTime={new Date(t).toISOString()} title={iso}>{new Date(t).toLocaleString()} <span className="muted">({relative(iso, Date.parse(catalog.bundle.generatedAt))})</span></time>;
}

/** Where a detection or the Send to SOAR action sends: the SOAR server, and its stack. */
function SendsTo({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const d = soarDestination(entity);
  if (!d) return null;
  const inst = d.instance ? catalog.bundle.instances.find((i) => i.id === d.instance) : undefined;
  return (
    <p>
      Sends to SOAR server <strong>{d.server ?? inst?.name ?? d.instance}</strong>
      {d.instance && (inst
        ? <> on the stack <Link to={searchPath({ instance: inst.id })}>{inst.name ?? inst.id}</Link></>
        : <span className="muted small"> (stack {d.instance}, not in this catalog)</span>)}
    </p>
  );
}

/** SOAR on object pages: a playbook's runs, an asset's connectivity, polling and the
 * playbooks using it, what sends containers to a label, where Send to SOAR sends. */
export function SoarPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const t = entity.type;
  const sendsToSoar = soarDestination(entity) && (isDetection(entity) || t === "adaptiveResponseAction");
  if (t === "soarPlaybook") return <PlaybookRuns catalog={catalog} entity={entity} />;
  if (t === "soarAsset") return <AssetSection catalog={catalog} entity={entity} />;
  if (t === "soarLabel") return <LabelSection catalog={catalog} entity={entity} />;
  if (sendsToSoar) {
    return (
      <section>
        <h2>SOAR</h2>
        <SendsTo catalog={catalog} entity={entity} />
      </section>
    );
  }
  return null;
}

function PlaybookRuns({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const r = playbookRuns(entity);
  if (!r) return null;
  const window = r.window ? fmtWindow(r.window) : "the last 30 days";
  return (
    <section>
      <h2>Runs</h2>
      <StatTiles label="Playbook runs">
        <StatTile value={r.runs.toLocaleString()} label={r.runs === 1 ? "run" : "runs"} note={`in ${window}`} />
        {r.failed !== undefined && (
          <StatTile value={r.failedPct !== undefined ? `${r.failedPct}%` : "—"} label="failed"
            note={`${r.failed.toLocaleString()} of ${r.runs.toLocaleString()} runs`} severity={r.failed ? "warning" : undefined} severityWord={false} />
        )}
      </StatTiles>
      {r.lastRun ? <p className="small">Last run <When catalog={catalog} iso={r.lastRun} /></p> : r.runs === 0 ? <p className="muted small">Not run in {window}.</p> : null}
    </section>
  );
}

function AssetSection({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const s = assetState(entity);
  const users = useMemo(() => assetUsers(catalog, entity), [catalog, entity]);
  const label = s?.pollLabel ? resolveSoarRef(catalog, entity, ["soarLabel"], s.pollLabel) : undefined;
  return (
    <>
      {s && (
        <section>
          <h2>Connectivity and polling</h2>
          <dl className="facts">
            {s.connectivity && (
              <div className="fact-pair">
                <dt>Connectivity</dt>
                <dd>
                  <span className={`status-label ${s.connectivity === "ok" ? "status-good" : "status-critical"}`}>{s.connectivity === "ok" ? "✓ Test passed" : "✕ Test failed"}</span>
                  {s.checkedAt && <> · checked <When catalog={catalog} iso={s.checkedAt} /></>}
                </dd>
              </div>
            )}
            {(s.polls !== undefined || s.pollLabel) && (
              <div className="fact-pair">
                <dt>Polling</dt>
                <dd>
                  {s.polls === false ? "Does not poll" : <>
                    Polls
                    {s.pollMinutes !== undefined && <> every {s.pollMinutes.toLocaleString()} minute{s.pollMinutes === 1 ? "" : "s"}</>}
                    {s.pollLabel && <> into label {label ? <Link to={entityPath(label.id)}>{s.pollLabel}</Link> : <>{s.pollLabel} <span className="muted small">(not in the catalog)</span></>}</>}
                  </>}
                </dd>
              </div>
            )}
          </dl>
        </section>
      )}
      <section>
        <h2>Playbooks using it</h2>
        {users.length
          ? <PagedList items={users} className="plain-list" render={(e) => <Item key={e.id} e={e} />} />
          : <p className="muted small">No playbook or automation rule in the catalog uses it.</p>}
      </section>
    </>
  );
}

function LabelSection({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const s = useMemo(() => labelSenders(catalog, entity), [catalog, entity]);
  const all = [...s.senders, ...s.assets];
  return (
    <section>
      <h2>Sent here by</h2>
      <p className="muted small">Detections and automation that send containers (findings, events) with this label to SOAR, and assets that poll for data into it. Playbooks with this label run on those containers.</p>
      {s.containers30d !== undefined && (
        <StatTiles label="Containers">
          <StatTile value={s.containers30d.toLocaleString()} label={s.containers30d === 1 ? "container" : "containers"} note="in the last 30 days" />
        </StatTiles>
      )}
      {all.length
        ? <PagedList items={all} className="plain-list" render={(e) => <Item key={e.id} e={e} />} />
        : <p className="muted small">Nothing in the catalog sends to it.</p>}
    </section>
  );
}
