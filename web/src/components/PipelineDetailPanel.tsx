import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { ruleTests, type PipelineDetail } from "../lib/ingestPipelines";
import { matchPartition, parsePartition, PartitionError, type PartitionField, type PartitionMatch } from "../lib/partition";
import { entityPath } from "../lib/routes";
import { METADATA_FIELDS, type MetadataChanges } from "../lib/spl2Metadata";

const LABEL = { sourcetype: "sourcetype", host: "host", index: "index" } as const;
const FIELD_PLURAL: Record<PartitionField, string> = { sourcetype: "sourcetypes", host: "hosts", index: "indexes", source: "sources" };

function partitionOf(catalog: Catalog, text: string, instance?: string): { match?: PartitionMatch; error?: string } {
  try {
    return { match: matchPartition(catalog, parsePartition(text), instance) };
  } catch (e) {
    return { error: e instanceof PartitionError ? e.message : String(e) };
  }
}

/** What a partition selects in the catalog: each field's objects, and the combinations it holds on. */
function PartitionMatches({ part: { match: m, error } }: { part: { match?: PartitionMatch; error?: string } }) {
  if (!m) return <div className="muted small">Not read as a partition ({error}): nothing matched.</div>;
  const sure = m.rows.filter((r) => r.result);
  const maybe = m.rows.length - sure.length;
  const shown = [...sure, ...m.rows.filter((r) => !r.result)].slice(0, 25);
  const link = (e: Entity | undefined, v: string | undefined) => (e ? <Link to={entityPath(e.id)}>{e.name}</Link> : v ? <code>{v}</code> : <span className="muted">?</span>);
  return (
    <div className="partition-matches">
      {m.fields.map((f) => {
        const found = m.byField[f];
        if (!found) return <div key={f} className="muted small">Only excludes {FIELD_PLURAL[f]} (NOT).</div>;
        return found.length ? (
          <div key={f} className="small">
            Matches {found.length.toLocaleString()} {found.length === 1 ? f : FIELD_PLURAL[f]}:{" "}
            {found.slice(0, 20).map((e, i) => <span key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.name}</Link></span>)}
            {found.length > 20 && <> and {(found.length - 20).toLocaleString()} more</>}
          </div>
        ) : <div key={f} className="muted small">No {f} in the catalog matches its {f} tests.</div>;
      })}
      {m.otherFields.length > 0 && (
        <div className="muted small">Also tests {m.otherFields.map((f) => <code key={f}>{f}</code>)}, which the catalog does not hold: what it selects may be less.</div>
      )}
      {m.fields.length > 1 && (
        <>
          <div className="small">
            {sure.length ? <>All its tests hold on {sure.length.toLocaleString()}{m.truncated ? "+" : ""} combination{sure.length === 1 ? "" : "s"} the catalog knows</> : <>No combination the catalog knows passes all its tests</>}
            {maybe > 0 && <>; {maybe.toLocaleString()} more may match (a field it tests is not linked there)</>}.
          </div>
          {shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table"><caption className="visually-hidden">Combinations the catalog knows that its tests match</caption>
                <thead><tr>{m.fields.map((f) => <th key={f}>{f}</th>)}<th /></tr></thead>
                <tbody>
                  {shown.map((r, i) => (
                    <tr key={i}>
                      {m.fields.map((f) => <td key={f}>{link(r.objects[f], r.values[f])}</td>)}
                      <td className="muted small">{r.result ? "" : "may match"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {m.rows.length > shown.length && <div className="muted small">and {(m.rows.length - shown.length).toLocaleString()}{m.truncated ? "+" : ""} more</div>}
        </>
      )}
    </div>
  );
}
const ok = (s: number) => s === 0 || (s >= 200 && s < 300);

/** What the imported pipeline detail export says about a pipeline: SPL2, source, destination. */
export function PipelineDetailPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const props = (entity.properties ?? {}) as { pipelineDetail?: PipelineDetail; overviewImportedBy?: string; overviewImportedAt?: string; metadataChanges?: MetadataChanges };
  const d = props.pipelineDetail;
  if (entity.type !== "dmPipeline" || !d || typeof d !== "object") return null;
  // Its preview partition, when it tests a field the catalog has, says what it reads; else its source rules do.
  const pv = d.preview;
  const part = pv?.partition ? partitionOf(catalog, pv.partition, entity.instance) : undefined;
  const byPartition = !!part?.match?.fields.length;
  // The catalog's sourcetypes, hosts and indexes its rules match (on its stack).
  const tests = byPartition ? [] : ruleTests(d.source);
  const reads = tests.map(([field, test]) => {
    const of = catalog.ofType(field);
    const own = of.filter((e) => e.instance === entity.instance);
    return [field, (own.length ? own : of).filter((e) => test(e.name))] as const;
  });
  const feeds = (d.linked ?? []).find((l) => l.type === "feeds");
  // What it sets that the catalog has, by field and name.
  const sets = new Map<string, Entity>();
  for (const l of d.linked ?? []) {
    const e = l.type === "writes" ? catalog.byId.get(l.to) : undefined;
    if (e) sets.set(`${e.type}\u0000${e.name}`, e);
  }
  const dest = feeds && catalog.byId.get(feeds.to);
  return (
    <section className="pipeline-detail">
      <h2>Pipeline details</h2>
      <p className="muted small">
        From the imported pipeline detail export{props.overviewImportedAt ? ` (${[props.overviewImportedBy, props.overviewImportedAt.slice(0, 10)].filter(Boolean).join(", ")})` : ""}.
      </p>
      <dl className="facts">
        {(d.runtimeProfile || d.version) && <div className="fact-pair"><dt>Runtime profile</dt><dd>{d.runtimeProfile ?? "—"}{d.version && <span className="muted"> · version {d.version}</span>}</dd></div>}
        {d.source?.length ? (
          <div className="fact-pair">
            <dt>Reads</dt>
            <dd>
              {d.source.map((r, i) => <div key={i}><code>{r.field} {r.operator} {r.values.join(", ")}</code></div>)}
              {reads.map(([field, found]) => found.length > 0 ? (
                <div key={field} className="small">
                  Matches {found.length.toLocaleString()} {LABEL[field]}{found.length === 1 ? "" : field === "index" ? "es" : "s"}:{" "}
                  {found.slice(0, 20).map((e, i) => <span key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.name}</Link></span>)}
                  {found.length > 20 && <> and {(found.length - 20).toLocaleString()} more</>}
                </div>
              ) : <div key={field} className="muted small">No {LABEL[field]} in the catalog matches it.</div>)}
              {byPartition
                ? <div className="muted small">What it reads comes from its preview partition (below), not these rules.</div>
                : !tests.length && <div className="muted small">Not a host, sourcetype or index rule the catalog can match.</div>}
            </dd>
          </div>
        ) : null}
        {d.destination && (
          <div className="fact-pair">
            <dt>Sends to</dt>
            <dd>
              {dest ? <Link to={entityPath(dest.id)}>{d.destination.name}</Link> : <code>{d.destination.name}</code>}
              {d.destination.namespace && <span className="muted"> · namespace {d.destination.namespace}</span>}
            </dd>
          </div>
        )}
        {METADATA_FIELDS.map((field) => {
          const c = props.metadataChanges?.[field];
          if (!c || !Array.isArray(c.to)) return null;
          const word = field === "index" ? "an index" : field === "host" ? "a host" : "a name";
          return (
            <div className="fact-pair" key={field}>
              <dt>Sets {field}</dt>
              <dd>
                {c.to.map((name) => {
                  const hit = sets.get(`${field}\u0000${name}`);
                  return <div key={name}>{hit ? <Link to={entityPath(hit.id)}>{name}</Link> : <><code>{name}</code> <span className="muted small">(not in the catalog)</span></>}</div>;
                })}
                {c.fromEvent && <div className="muted small">{c.to.length ? `It can also take ${word} from the event, which cannot be listed.` : `It takes ${word} from the event, so it cannot be listed.`}</div>}
                {c.keeps && <div className="muted small">Other events keep their {field}.</div>}
              </dd>
            </div>
          );
        })}
        {d.parameters && (
          <div className="fact-pair">
            <dt>Parameters</dt>
            <dd>{Object.entries(d.parameters).map(([k, v]) => <div key={k}><code>${k}</code> = <code>{v}</code></div>)}</dd>
          </div>
        )}
        {pv && (
          <div className="fact-pair">
            <dt>Preview data</dt>
            <dd>
              {pv.source && <div><code>{pv.source}</code>{pv.kind && <span className="muted"> ({pv.kind})</span>}</div>}
              {pv.partition && (
                <>
                  <div>Partition <code>{pv.partition}</code></div>
                  {byPartition && <div className="muted small">It reads what is in a combination on which the whole partition holds.</div>}
                  {part && <PartitionMatches part={part} />}
                </>
              )}
              {(pv.maxEvents !== undefined || pv.earliest) && (
                <div className="muted small">
                  {[pv.maxEvents !== undefined && `at most ${pv.maxEvents.toLocaleString()} events`, pv.earliest && `from ${pv.earliest} to ${pv.latest ?? "now"}`].filter(Boolean).join(", ")}
                </div>
              )}
            </dd>
          </div>
        )}
        {d.files?.length ? (
          <div className="fact-pair">
            <dt>Files</dt>
            <dd>
              {d.files.map((f) => (
                <div key={f.file}>
                  {f.file}:{" "}
                  {ok(f.status) ? "read" : <span className="status-label status-warning">! {f.status}{f.message ? ` ${f.message}` : ""}</span>}
                </div>
              ))}
            </dd>
          </div>
        ) : null}
      </dl>
      {d.spl2 && (
        <>
          <h3>SPL2</h3>
          <pre className="code">{d.spl2}</pre>
        </>
      )}
    </section>
  );
}
