import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { sourceTest, type PipelineDetail } from "../lib/ingestPipelines";
import { entityPath } from "../lib/routes";

const ok = (s: number) => s === 0 || (s >= 200 && s < 300);

/** What the imported pipeline detail export says about a pipeline: SPL2, source, destination. */
export function PipelineDetailPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const props = (entity.properties ?? {}) as { pipelineDetail?: PipelineDetail; overviewImportedBy?: string; overviewImportedAt?: string };
  const d = props.pipelineDetail;
  if (entity.type !== "dmPipeline" || !d || typeof d !== "object") return null;
  // The catalog's sourcetypes its rules match (on its stack).
  const tests = (d.source ?? []).filter((r) => r.field.toLowerCase() === "sourcetype")
    .flatMap((r) => r.values.map((v) => sourceTest(r.operator, v)).filter((t): t is (n: string) => boolean => !!t));
  const reads = tests.length ? catalog.ofType("sourcetype").filter((e) => e.instance === entity.instance && tests.some((t) => t(e.name))) : [];
  const feeds = (d.linked ?? []).find((l) => l.type === "feeds");
  const dest = feeds && catalog.byId.get(feeds.to);
  const pv = d.preview;
  return (
    <section className="pipeline-detail">
      <h2>Pipeline details</h2>
      <p className="muted small">
        From the pipeline detail export imported on the Build page{props.overviewImportedAt ? ` (${[props.overviewImportedBy, props.overviewImportedAt.slice(0, 10)].filter(Boolean).join(", ")})` : ""}.
      </p>
      <dl className="facts">
        {(d.runtimeProfile || d.version) && <div className="fact-pair"><dt>Runtime profile</dt><dd>{d.runtimeProfile ?? "—"}{d.version && <span className="muted"> · version {d.version}</span>}</dd></div>}
        {d.source?.length ? (
          <div className="fact-pair">
            <dt>Reads</dt>
            <dd>
              {d.source.map((r, i) => <div key={i}><code>{r.field} {r.operator} {r.values.join(", ")}</code></div>)}
              {reads.length > 0 ? (
                <div className="small">
                  Matches {reads.length.toLocaleString()} sourcetype{reads.length === 1 ? "" : "s"}:{" "}
                  {reads.slice(0, 20).map((e, i) => <span key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.name}</Link></span>)}
                  {reads.length > 20 && <> and {(reads.length - 20).toLocaleString()} more</>}
                </div>
              ) : <div className="muted small">{tests.length ? "No sourcetype in the catalog matches it." : "Not a sourcetype rule the catalog can match."}</div>}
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
              {pv.partition && <div>Partition <code>{pv.partition}</code></div>}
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
