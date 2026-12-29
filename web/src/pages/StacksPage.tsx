import { useMemo, useRef, type ReactNode } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { compareStacks, hasFingerprints, partLabel, splunkStacks, withChoice, type RowState, type StackRow } from "../lib/fingerprints";
import { IN_SPLUNK } from "../lib/splunkSource";
import { countByType, STATES } from "../lib/stacksView";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { wholeCatalog } from "../lib/stacks";
import { useHistoryParams } from "../lib/urlState";
import { onTabKeys } from "../lib/tabKeys";
import { versionMatrix } from "../lib/appVersionMatrix";
import { AppVersionMatrix } from "../components/AppVersionMatrix";

/** The page's two views: knowledge objects compared by fingerprint, and app versions. */
function StacksTabs({ view, pick }: { view: "objects" | "apps"; pick: (v: "objects" | "apps") => void }) {
  const tabs = [["objects", "Knowledge objects"], ["apps", "Apps"]] as const;
  return (
    <div className="tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
      {tabs.map(([id, label]) => (
        <button key={id} id={`stacks-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="stacks-panel"
          tabIndex={view === id ? 0 : -1} className={view === id ? "tab active" : "tab"} onClick={() => pick(id)}>{label}</button>
      ))}
    </div>
  );
}

/** Knowledge objects of two stacks compared by the fingerprint of their settings. */
export function StacksPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const listHeading = useRef<HTMLHeadingElement>(null);
  // Splunk stacks only: SOAR and UBA have no knowledge objects.
  const stacks = splunkStacks(catalog.bundle);
  const own = stacks.find((i) => !i.imported) ?? stacks[0];
  const a = stacks.find((i) => i.id === params.get("a"))?.id ?? own?.id ?? "";
  const b = stacks.find((i) => i.id === params.get("b") && i.id !== a)?.id ?? stacks.find((i) => i.id !== a)?.id ?? "";
  const name = (id: string) => stacks.find((i) => i.id === id)?.name ?? id;
  const rows = useMemo(() => (a && b ? compareStacks(catalog.bundle, a, b) : []), [catalog, a, b]);
  const show = (STATES as string[]).includes(params.get("show") ?? "") ? (params.get("show") as RowState) : "different";
  const type = params.get("type") ?? "";
  const set = (k: string, v: string) => setParams(withChoice(params, a, b, k, v));
  // One pass per comparison: rows per type and state, the types, and the rows of the type chosen.
  const { byType } = useMemo(() => countByType(rows), [rows]);
  const types = useMemo(() => ([...byType.keys()] as Entity["type"][]).sort((x, y) => typeLabel(x).localeCompare(typeLabel(y))), [byType]);
  const ofType = useMemo(() => (type ? rows.filter((r) => r.type === type) : rows), [rows, type]);
  const counts = useMemo(() => countByType(ofType).total, [ofType]);
  const shown = useMemo(() => ofType.filter((r) => r.state === show), [ofType, show]);
  const fingerprinted = useMemo(() => (a && b ? hasFingerprints(catalog.bundle, [a, b]) : true), [catalog, a, b]);
  // App versions need two places to compare: two stacks, or a stack and a deployment server.
  const appColumns = useMemo(() => versionMatrix(catalog).columns.length, [catalog]);
  const view = params.get("view") === "apps" && appColumns >= 2 ? "apps" : "objects";
  const pick = (v: "objects" | "apps") => {
    const next = new URLSearchParams(params);
    if (v === "apps") next.set("view", "apps");
    else next.delete("view");
    setParams(next);
  };
  const tabs = appColumns >= 2 ? <StacksTabs view={view} pick={pick} /> : null;
  // The Knowledge objects view is the tab panel the tabs point to (when there are tabs).
  const objectsPanel = (children: ReactNode) =>
    tabs ? <div id="stacks-panel" role="tabpanel" aria-labelledby="stacks-tab-objects">{children}</div> : <>{children}</>;

  if (view === "apps") {
    return (
      <div className="page stacks-page">
        <h1>Stacks</h1>
        <p className="lede">Which version of each app runs on each stack and deployment server, and where it differs, is behind Splunkbase or is not listed for the stack&apos;s Splunk version.</p>
        {tabs}
        <div id="stacks-panel" role="tabpanel" aria-labelledby="stacks-tab-apps"><AppVersionMatrix catalog={catalog} /></div>
      </div>
    );
  }

  if (stacks.length < 2) {
    return (
      <div className="page stacks-page">
        <h1>Stacks</h1>
        {tabs}
        {objectsPanel(<p>
          This catalog has {stacks.length ? "one Splunk stack" : "no Splunk stack"}.{" "}
          {IN_SPLUNK
            ? <>Import another (<Link to="/build?tab=imports">Build, Imports</Link>, Export and import)</>
            : <>Combine its catalog with another stack&apos;s (<code>delvecat-ingest merge</code>) and open the result with <em>Load catalog</em></>}{" "}
          to see which of their knowledge objects are the same, which differ, and which are on one only.
        </p>)}
      </div>
    );
  }

  const label: Record<RowState, string> = {
    different: "Settings differ",
    onlyA: `Only on ${name(a)}`,
    onlyB: `Only on ${name(b)}`,
    same: "Same settings",
    unknown: "Not compared",
  };
  const status = (r: StackRow) => {
    const bits = [r.state === "different" && r.parts.length ? `${label.different}: ${r.parts.map(partLabel).join(", ")}` : label[r.state]];
    if (r.enabledDiffers) bits.push(`enabled on ${r.a?.disabled ? name(b) : name(a)} only`);
    if (r.permissionsDiffer) bits.push("sharing or roles differ");
    return bits.join("; ");
  };
  const link = (e: Entity | undefined, stack: string) =>
    e ? (wholeCatalog(catalog.bundle) === catalog.bundle ? <Link to={entityPath(e.id)}>{name(stack)}</Link> : name(stack)) : null;

  return (
    <div className="page stacks-page">
      <h1>Stacks</h1>
      <p className="lede">
        The knowledge objects of two stacks, compared by a fingerprint of all their settings as Splunk reports them (also
        those the catalog does not keep, such as a search&apos;s alert threshold or display settings), made when each catalog
        was built. Enabled or not, sharing and roles are compared apart.
      </p>
      {tabs}
      {objectsPanel(<>
      <div className="filters stacks-pick">
        <label>Stack A{" "}
          <select value={a} onChange={(e) => set("a", e.target.value)}>
            {byLabel(stacks, (i) => i.name ?? i.id).map((i) => <option key={i.id} value={i.id}>{i.name ?? i.id}</option>)}
          </select>
        </label>
        <label>Stack B{" "}
          <select value={b} onChange={(e) => set("b", e.target.value)}>
            {byLabel(stacks.filter((i) => i.id !== a), (i) => i.name ?? i.id).map((i) => <option key={i.id} value={i.id}>{i.name ?? i.id}</option>)}
          </select>
        </label>
        <label>Type{" "}
          <select value={type} onChange={(e) => set("type", e.target.value)}>
            <option value="">All types</option>
            {byLabel(types, typeLabel).map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}
          </select>
        </label>
      </div>

      {!fingerprinted && (catalog.bundle.redaction ? (
        <p className="notice">
          Neither {name(a)} nor {name(b)} has fingerprints: this catalog is redacted, and redaction leaves them out (they
          hash the real settings, names included). Settings cannot be compared here, only which objects are on one stack
          only. Compare stacks in the catalog as built, before it is redacted.
        </p>
      ) : (
        <p className="notice">
          Neither {name(a)} nor {name(b)} has fingerprints: their catalogs were built before Licoryx Delvecat 0.51.0, so
          their settings cannot be compared (only which objects are on one stack only). Build both again with 0.51.0 or
          later.
        </p>
      ))}

      <div className="chips" role="group" aria-label="Show">
        {STATES.map((s) => (
          <button key={s} type="button" className={`btn btn-small${s === show ? " btn-selected" : ""}`} aria-pressed={s === show} onClick={() => set("show", s)}>
            {label[s]} <span className="muted">({counts[s].toLocaleString()})</span>
          </button>
        ))}
      </div>

      <section>
        <h2 ref={listHeading}>{label[show]} <span className="muted">({shown.length.toLocaleString()})</span></h2>
        <DataTable rows={shown} rowKey={(r) => r.key} csvName={`delvecat-stacks-${a}-${b}-${show}.csv`} limit={200}
          empty={show === "different" ? "No knowledge object differs between these stacks." : "None."}
          columns={[
            { label: "Object", value: (r) => r.name },
            { label: "Type", value: (r) => typeLabel(r.type) },
            { label: "App", value: (r) => r.app ?? "" },
            { label: "Status", value: status },
            // In the CSV, which stacks have the object (the cell's links name them).
            { label: "Open", csvLabel: "On", value: (r) => [r.a && name(a), r.b && name(b)].filter(Boolean).join(", "), noSort: true, render: (r) => <>{link(r.a, a)}{r.a && r.b ? " · " : ""}{link(r.b, b)}</> },
          ]} />
      </section>

      <section>
        <h2>By type</h2>
        <div className="table-wrap">
        <table className="mini-table"><caption className="visually-hidden">Objects by type</caption>
          <thead>
            <tr><th>Type</th>{STATES.map((s) => <th key={s} className="num">{label[s]}</th>)}</tr>
          </thead>
          <tbody>
            {types.map((t) => (
              <tr key={t}>
                <td><button type="button" className="link-btn" onClick={() => {
                  set("type", t);
                  // The list it filters is above, out of view: go to it, or nothing seems to happen.
                  requestAnimationFrame(() => listHeading.current?.scrollIntoView({ block: "start" }));
                }}>{typeLabel(t)}</button></td>
                {STATES.map((s) => { const n = byType.get(t)?.[s] ?? 0; return <td key={s} className="num">{n ? n.toLocaleString() : <span className="cell-empty"><span aria-hidden="true">—</span><span className="visually-hidden">none</span></span>}</td>; })}
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        <p className="muted small">
          Not compared: built by a version without fingerprints (before 0.51.0), or by one whose fingerprints follow
          other rules (build both stacks with the same version). Lookup files&apos; rows and KV Store
          collections&apos; records are data, not settings: not compared. Objects that only one stack&apos;s build read (a part
          left out of a build) show as on one only.
        </p>
      </section>
      </>)}
    </div>
  );
}
