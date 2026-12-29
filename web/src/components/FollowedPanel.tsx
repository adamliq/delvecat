import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { buildChanges, type ChangedLink } from "../lib/changes";
import type { Catalog } from "../lib/catalog";
import { checkTitle } from "../lib/findings";
import { exportFollowList, feedEmpty, followFeed, importFollowList, markSeen, unfollow, useFollowed, type FollowFeed } from "../lib/follow";
import { downloadText } from "../lib/health";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { useRiskMap } from "../lib/risk";
import { DiffTable, keyLabel } from "./DiffTable";

/** Lines listed per kind of change before "and N more". */
const ITEM_LIMIT = 8;
const KIND_WORD = { object: "", domain: "Domain", product: "Data product" } as const;

/** A problem's summary cut to a line. */
const short = (text: string) => (text.length > 110 ? `${text.slice(0, 109)}…` : text);
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : "");

function More({ n }: { n: number }) {
  return n > ITEM_LIMIT ? <li className="muted">…and {(n - ITEM_LIMIT).toLocaleString()} more</li> : null;
}

function Obj({ e }: { e: Entity }) {
  return <><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></>;
}

function End({ catalog, id }: { catalog: Catalog; id: string }) {
  const e = catalog.byId.get(id);
  return e ? <Link to={entityPath(id)}>{e.displayName ?? e.name}</Link> : <span className="muted">{id}</span>;
}

function Links({ catalog, title, list }: { catalog: Catalog; title: string; list: ChangedLink[] }) {
  if (!list.length) return null;
  return (
    <div>
      <h4>{title} <span className="muted">({list.length.toLocaleString()})</span></h4>
      <ul className="plain-list small">
        {list.slice(0, ITEM_LIMIT).map((l) => <li key={`${l.from}|${l.type}|${l.to}`}><End catalog={catalog} id={l.from} /> <code>{l.type}</code> <End catalog={catalog} id={l.to} /></li>)}
        <More n={list.length} />
      </ul>
    </div>
  );
}

/** One followed item: what changed since it was last looked at. */
function FeedItem({ catalog, f }: { catalog: Catalog; f: FollowFeed }) {
  const t = f.target;
  const risky = f.atRisk.length > 0;
  const worst = f.atRisk.some((x) => x.risk.severity === "critical") ? "critical" : "warning";
  return (
    <li className="followed-item">
      <h3 className="followed-title">
        {KIND_WORD[t.kind] && <span className="badge">{KIND_WORD[t.kind]}</span>}{" "}
        {t.entity && <span className="muted rel-type">{typeLabel(t.entity.type)}</span>}{" "}
        {t.missing && t.kind !== "object" ? t.label : <Link to={t.to}>{t.label}</Link>}
        {risky && <> <span className={`status-label status-${worst}`} title={f.atRisk.slice(0, 3).map((x) => `${x.entity.displayName ?? x.entity.name}: ${x.risk.causes[0]?.root.displayName ?? x.risk.causes[0]?.root.name ?? "upstream"} has a problem`).join("; ")}>At risk{t.kind !== "object" ? ` (${f.atRisk.length.toLocaleString()})` : ""}</span></>}
      </h3>
      <p className="muted small">
        {f.seen?.looked ? <>Since you looked, {when(f.seen.looked)}</> : f.seen ? <>Since you followed it: from the build of {when(f.seen.at)}</> : "Since the build before"}
        {f.steps > 0 ? ` · ${f.steps} build${f.steps === 1 ? "" : "s"}` : " · no build since"}
        {f.capped && " · that is older than the builds kept: only the ones kept are counted"}
        {t.kind !== "object" && ` · covers ${t.members.length.toLocaleString()} indexes and sourcetypes`}
        {" · "}<button type="button" className="link-btn" onClick={() => markSeen(catalog, [t.id])}>Mark as seen<span className="visually-hidden"> {t.label}</span></button>
        {" · "}<button type="button" className="link-btn" onClick={() => unfollow(t.id)}>Unfollow<span className="visually-hidden"> {t.label}</span></button>
      </p>
      {t.missing && <p className="small muted">{t.kind === "object" ? "No longer in this catalog." : `No ${t.kind === "domain" ? "domain" : "data product"} of this name in this catalog.`}</p>}
      <div className="rel-grid followed-grid">
        {f.modified.length > 0 && (
          <div>
            <h4>Modified <span className="muted">({f.modified.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">
              {f.modified.slice(0, ITEM_LIMIT).map(({ entity, rows }) => (
                <li key={entity.id}>
                  {rows.length ? (
                    <details>
                      <summary>{typeLabel(entity.type)} {entity.displayName ?? entity.name} <span className="muted">{rows.map((r) => keyLabel(r.key)).slice(0, 3).join(", ")}{rows.length > 3 ? "…" : ""}</span></summary>
                      <p><Link to={entityPath(entity.id)}>Open {entity.displayName ?? entity.name}</Link></p>
                      <DiffTable rows={rows} />
                    </details>
                  ) : <><Obj e={entity} /> <span className="muted">(details not kept)</span></>}
                </li>
              ))}
              <More n={f.modified.length} />
            </ul>
          </div>
        )}
        {f.added.length > 0 && (
          <div>
            <h4>Added <span className="muted">({f.added.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">{f.added.slice(0, ITEM_LIMIT).map((e) => <li key={e.id}><Obj e={e} /></li>)}<More n={f.added.length} /></ul>
          </div>
        )}
        {f.removed.length > 0 && (
          <div>
            <h4>Removed <span className="muted">({f.removed.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">{f.removed.slice(0, ITEM_LIMIT).map((r) => <li key={r.id}><span className="muted rel-type">{typeLabel(r.type as Entity["type"])}</span> {r.name}</li>)}<More n={f.removed.length} /></ul>
          </div>
        )}
        <Links catalog={catalog} title="Relationships gained" list={f.linksGained} />
        <Links catalog={catalog} title="Relationships lost" list={f.linksLost} />
        {f.newFindings.length > 0 && (
          <div>
            <h4>New findings <span className="muted">({f.newFindings.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">
              {f.newFindings.slice(0, ITEM_LIMIT).map((x, i) => (
                <li key={`${x.entity.id}|${x.check}|${i}`}>
                  <span className={`status-label status-${x.status}`}>{x.status}</span> {checkTitle(x.check)}{t.kind !== "object" && <> · <Link to={`${entityPath(x.entity.id)}?tab=health`}>{x.entity.displayName ?? x.entity.name}</Link></>}
                  {x.since && <span className="muted"> · since {when(x.since)}</span>}
                </li>
              ))}
              <More n={f.newFindings.length} />
            </ul>
          </div>
        )}
        {f.goneFindings.length > 0 && (
          <div>
            <h4>Findings gone <span className="muted">({f.goneFindings.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">
              {f.goneFindings.slice(0, ITEM_LIMIT).map((x) => (
                <li key={`${x.id}|${x.check}`}>{checkTitle(x.check)}{t.kind !== "object" && <> · {x.entity ? <Link to={entityPath(x.id)}>{x.entity.displayName ?? x.entity.name}</Link> : <span className="muted">{x.id} (removed)</span>}</>}</li>
              ))}
              <More n={f.goneFindings.length} />
            </ul>
          </div>
        )}
        {risky && (
          <div>
            <h4>At risk <span className="muted">({f.atRisk.length.toLocaleString()})</span></h4>
            <ul className="plain-list small">
              {f.atRisk.slice(0, ITEM_LIMIT).map(({ entity, risk }) => {
                const c = risk.causes[0];
                return (
                  <li key={entity.id}>
                    {t.kind !== "object" && <><Obj e={entity} />: </>}upstream {c ? <Link to={entityPath(c.root.id)}>{c.root.displayName ?? c.root.name}</Link> : "object"} {c?.problems[0]?.summary ? <span className="muted">({short(c.problems[0].summary)})</span> : null}
                    {risk.causes.length > 1 && <span className="muted"> and {risk.causes.length - 1} more</span>}
                  </li>
                );
              })}
              <More n={f.atRisk.length} />
            </ul>
          </div>
        )}
      </div>
    </li>
  );
}

/**
 * Home's Followed panel: for each object, domain and data product followed in this browser,
 * what changed since you last looked. The follow list exports and imports as JSON.
 */
export function FollowedPanel({ catalog }: { catalog: Catalog }) {
  const ids = useFollowed();
  const risk = useRiskMap(catalog);
  const builds = useMemo(() => buildChanges(catalog), [catalog]);
  // ids is a new list whenever the follow list or what was last seen changes.
  const feeds = useMemo(() => ids.map((id) => followFeed(catalog, id, risk, builds)), [catalog, ids, risk, builds]);
  const [note, setNote] = useState<string>();
  const file = useRef<HTMLInputElement>(null);
  const changed = feeds.filter((f) => !feedEmpty(f));
  const quiet = feeds.filter(feedEmpty);
  const onFile = async (f: File | undefined) => {
    if (!f) return;
    try {
      const n = importFollowList(await f.text(), catalog);
      setNote(n ? `Following ${n.toLocaleString()} more.` : "Nothing new in that list: all of it is followed already.");
    } catch (err) {
      setNote(err instanceof Error ? err.message : String(err));
    }
    if (file.current) file.current.value = "";
  };
  return (
    <section aria-labelledby="followed-h" className="followed">
      <h2 id="followed-h">Followed {ids.length > 0 && <span className="muted">({ids.length.toLocaleString()})</span>}</h2>
      {ids.length === 0 ? (
        <p className="muted small">Follow an object, a domain or a data product (the <em>Follow</em> button on its page) to see here what changed for it since you last looked. The list is kept in this browser.</p>
      ) : (
        <>
          {changed.length === 0 && <p className="muted">Nothing new since you looked.{risk ? "" : " Working out what is at risk…"}</p>}
          <ul className="plain-list followed-list">{changed.map((f) => <FeedItem key={f.target.id} catalog={catalog} f={f} />)}</ul>
          {quiet.length > 0 && (
            <p className="small"><span className="muted">Nothing new for </span>
              {quiet.map((f, i) => <span key={f.target.id}>{i > 0 && ", "}<Link to={f.target.to}>{f.target.label}</Link></span>)}
            </p>
          )}
        </>
      )}
      <p className="small followed-actions">
        {ids.length > 0 && <><button type="button" className="btn btn-small" onClick={() => markSeen(catalog)}>Mark all as seen</button>{" "}</>}
        {ids.length > 0 && <><button type="button" className="btn btn-small" onClick={() => downloadText("delvecat-follow.json", exportFollowList(ids), "application/json")}>Export follow list</button>{" "}</>}
        <button type="button" className="btn btn-small" onClick={() => file.current?.click()}>Import follow list</button>
        <input ref={file} type="file" accept=".json,application/json" hidden tabIndex={-1} aria-label="Follow list file" onChange={(e) => void onFile(e.target.files?.[0])} />
        {note && <span className="muted" role="status"> {note}</span>}
      </p>
    </section>
  );
}
