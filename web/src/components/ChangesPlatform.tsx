import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import type { RangeChanges } from "../lib/changes";
import { downloadText } from "../lib/health";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { countByType, platformChanges, platformCsv, platformEmpty, type MachineRef } from "../lib/platformChanges";
import { entityPath } from "../lib/routes";
import { usePrinting } from "../lib/printing";
import { StackTag } from "./StackTag";

const LIST_LIMIT = 200;

function Machine({ m, multi }: { m: MachineRef; multi: boolean }) {
  return (
    <>
      {m.present ? <Link to={entityPath(m.id)}>{m.name}</Link> : <span>{m.name} <span className="muted small">(removed since)</span></span>}
      {multi && <StackTag instance={m.stack} />}
    </>
  );
}

/** The machines of a move or group: on screen the first LIST_LIMIT (the CSV has every one);
 * printed, every one, as the change window report says it shows. */
function Machines({ items, multi }: { items: MachineRef[]; multi: boolean }) {
  const printing = usePrinting();
  if (!items.length) return <span className="muted">—</span>;
  const limit = printing ? items.length : LIST_LIMIT;
  return (
    <>
      {items.slice(0, limit).map((m, i) => <span key={m.id}>{i > 0 && ", "}<Machine m={m} multi={multi} /></span>)}
      {items.length > limit && <span className="muted"> and {(items.length - limit).toLocaleString()} more (in the CSV)</span>}
    </>
  );
}

/** A type's label in running text: lower case, but Splunk keeps its capital. */
const inText = (label: string) => (label.startsWith("Splunk") ? label : label.charAt(0).toLowerCase() + label.slice(1));
const typesText = (items: MachineRef[]) => countByType(items).map(([t, n]) => `${n.toLocaleString()} ${inText(n === 1 ? typeLabel(t as Entity["type"]) : pluralTypeLabel(t as Entity["type"]))}`).join(", ");

/**
 * Changes, Platform: the selected range of builds summed up by kind of platform change, as a
 * change window report (printable, and as CSV). Version moves, servers by role, role
 * changes, forwarders and deployment clients new and gone, server class membership.
 */
export function ChangesPlatform({ catalog, changes, title, latest = true }: { catalog: Catalog; changes: RangeChanges; title: string; latest?: boolean }) {
  const p = useMemo(() => platformChanges(catalog, changes), [catalog, changes]);
  // A printed report shows every move's machines.
  const printing = usePrinting();
  const multi = catalog.bundle.instances.length > 1;
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const csv = () => downloadText("delvecat-platform-changes.csv", platformCsv(p, stackName));
  return (
    <div className="stack changes-platform">
      <div className="print-only">
        <h2>Change window report</h2>
        <p>{title}</p>
      </div>
      <p className="muted small print-hide">
        Servers, forwarders and deployment clients, summed up: a fleet upgrade is one line. From the settings each build kept before and after; data volumes and licence use are measurements, not kept per build, so they are not compared.
      </p>
      <p className="small print-hide">
        <button type="button" className="btn btn-small" onClick={() => window.print()}>Print change window report</button>{" "}
        <button type="button" className="btn btn-small" onClick={csv} disabled={platformEmpty(p)}>Download CSV</button>
      </p>
      {!latest && <p className="muted small">This range ends before the latest build: the roles of servers added and the server classes of clients added are those they have in the latest build.</p>}
      {p.noDetails > 0 && (
        <p className="muted small">{p.noDetails.toLocaleString()} modified machine{p.noDetails === 1 ? "" : "s"} without the settings before and after (a public catalog lists what changed, not how; a build keeps the details of a limited number of objects): their version and role changes are not counted.</p>
      )}
      {platformEmpty(p) ? <p className="muted">No platform changes in this range: no Splunk server, forwarder or deployment client was added, removed, upgraded or moved between server classes.</p> : (
        <>
          <section aria-labelledby="pf-versions-h">
            <h3 id="pf-versions-h">Version moves <span className="muted">({p.versionMoves.reduce((n, m) => n + m.items.length, 0).toLocaleString()})</span></h3>
            {p.versionMoves.length === 0 ? <p className="muted small">No version changed.</p> : (
              <ul className="plain-list">
                {p.versionMoves.map((mv) => (
                  <li key={`${mv.from}|${mv.to}`}>
                    <details open={printing ? true : undefined}>
                      <summary><strong>{mv.from} → {mv.to}</strong>: {typesText(mv.items)}</summary>
                      <p className="small"><Machines items={mv.items} multi={multi} /></p>
                    </details>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section aria-labelledby="pf-servers-h">
            <h3 id="pf-servers-h">Splunk servers added and removed, by role</h3>
            {p.servers.length === 0 ? <p className="muted small">No Splunk server was added or removed.</p> : (
              <div className="table-wrap">
                <table className="mini-table changes-by-type" aria-labelledby="pf-servers-h">
                  <thead><tr><th scope="col">Role</th><th scope="col">Added</th><th scope="col">Removed</th></tr></thead>
                  <tbody>
                    {p.servers.map((g) => (
                      <tr key={g.role}><th scope="row">{g.role}</th><td><Machines items={g.added} multi={multi} /></td><td><Machines items={g.removed} multi={multi} /></td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {p.ungrouped > 0 && <p className="muted small">{p.ungrouped.toLocaleString()} removed by an older build, which did not keep their roles or server classes.</p>}
          </section>
          {p.roleChanges.length > 0 && (
            <section aria-labelledby="pf-roles-h">
              <h3 id="pf-roles-h">Roles changed <span className="muted">({p.roleChanges.length.toLocaleString()})</span></h3>
              <div className="table-wrap">
                <table className="mini-table" aria-labelledby="pf-roles-h">
                  <thead><tr><th scope="col">Server</th><th scope="col">Gained</th><th scope="col">Lost</th></tr></thead>
                  <tbody>
                    {p.roleChanges.map((c) => (
                      <tr key={c.machine.id}><th scope="row"><Machine m={c.machine} multi={multi} /></th><td>{c.gained.join(", ") || <span className="muted">—</span>}</td><td>{c.lost.join(", ") || <span className="muted">—</span>}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
          <section aria-labelledby="pf-fleet-h">
            <h3 id="pf-fleet-h">Forwarders and deployment clients</h3>
            {!p.fleet.added.length && !p.fleet.removed.length ? <p className="muted small">None new, none gone.</p> : (
              <div className="rel-grid">
                <div><h4>New <span className="muted">({p.fleet.added.length.toLocaleString()})</span></h4>{p.fleet.added.length > 0 && <p className="small muted">{typesText(p.fleet.added)}</p>}<p className="small"><Machines items={p.fleet.added} multi={multi} /></p></div>
                <div><h4>Gone <span className="muted">({p.fleet.removed.length.toLocaleString()})</span></h4>{p.fleet.removed.length > 0 && <p className="small muted">{typesText(p.fleet.removed)}</p>}<p className="small"><Machines items={p.fleet.removed} multi={multi} /></p></div>
              </div>
            )}
          </section>
          <section aria-labelledby="pf-classes-h">
            <h3 id="pf-classes-h">Server class membership <span className="muted">({p.serverClasses.length.toLocaleString()})</span></h3>
            {p.serverClasses.length === 0 ? <p className="muted small">No deployment client joined or left a server class.</p> : (
              <div className="table-wrap">
                <table className="mini-table" aria-labelledby="pf-classes-h">
                  <thead><tr><th scope="col">Server class</th><th scope="col">Joined</th><th scope="col">Left</th></tr></thead>
                  <tbody>
                    {p.serverClasses.map((c) => (
                      <tr key={c.serverClass}><th scope="row">{c.serverClass}</th><td><Machines items={c.joined} multi={multi} /></td><td><Machines items={c.left} multi={multi} /></td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
