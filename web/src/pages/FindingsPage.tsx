import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FILTER } from "../lib/filterLabels";
import { NoMatches } from "../components/NoMatches";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import { useCatalog } from "../lib/CatalogContext";
import { AckControl, NewBadge, RemedyBox, webUrlOf } from "../components/HealthParts";
import { ackStore, type Ack, type AckState } from "../lib/acks";
import { checkTitle, filterFindings, findingTeams, NO_OWNER, prepareFindingText, sortFindings, splunkOwner } from "../lib/findings";
import { runSliced } from "../lib/sliced";
import { ago, findingsByName, presentSections, hasPrevious, previousBuildAt, sectionOf, withAcks, type Item } from "../lib/healthView";
import { usePrinting } from "../lib/printing";
import { IN_SPLUNK, splunkHomeUrl } from "../lib/splunkSource";
import { typeGroup, typeLabel } from "../lib/labels";
import { StatusLabel } from "../components/StatusLabel";
import { useHistoryParams } from "../lib/urlState";
import { StatTile, StatTiles } from "../components/StatTile";
import { FilterBar } from "../components/FilterBar";
import { inOrder } from "../lib/order";
import { Titled } from "../components/Titled";

// Findings printed at most, each with how to fix it; the CSV has them all.
const PRINT_MAX_FINDINGS = 500;

const entityPath = (id: string) => `/entity/${encodeURIComponent(id)}`;

/** Every warning and critical check in the catalog, in one list. */
export function FindingsPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const store = useMemo(() => ackStore(), []);
  const [acks, setAcks] = useState<Ack[]>([]);
  const [canWrite, setCanWrite] = useState(false);
  // Findings acknowledged during this visit stay in view (with Undo) until the filters change.
  const [kept, setKept] = useState<Set<string>>(() => new Set());
  useEffect(() => setKept(new Set()), [params]);
  useEffect(() => {
    let live = true;
    store.list().then((a) => live && setAcks(a)).catch(() => undefined);
    store.canWrite().then((w) => live && setCanWrite(w)).catch(() => undefined);
    return () => { live = false; };
  }, [store]);
  // Stable callbacks, so the table's columns (and the order it was sorted in) survive renders.
  const save = useCallback(async (x: Item, state: AckState, days: number | undefined, note: string) => {
    const until = days ? new Date(Date.now() + days * 86400000).toISOString() : undefined;
    const ack = await store.save({ entity: x.entity.id, check: x.check, state, until, status: x.status, note: note || undefined });
    setKept((k) => new Set(k).add(`${x.entity.id}|${x.check}`));
    setAcks((a) => [...a.filter((y) => y._key !== ack._key), ack]);
  }, [store]);
  const remove = useCallback(async (ack: Ack) => {
    await store.remove(ack._key);
    setAcks((a) => a.filter((y) => y._key !== ack._key));
  }, [store]);
  const ackMap = useMemo(() => new Map(acks.map((a) => [`${a.entity}\u0000${a.check}`, a])), [acks]);
  const showHandled = params.get("acked") === "1";
  // Read and sorted once (most severe first, then by finding and object); acknowledging one
  // then only re-marks findings.
  const raw = useMemo(() => sortFindings(findingsByName(catalog), true), [catalog]);
  const everything = useMemo(() => withAcks(raw, ackMap), [raw, ackMap]);
  const all = useMemo(() => everything.filter((x) => showHandled || !x.handled || kept.has(`${x.entity.id}|${x.check}`)), [everything, showHandled, kept]);
  const handled = useMemo(() => everything.filter((x) => x.handled).length, [everything]);
  const areaOptions = useMemo(() => presentSections(all, (i) => sectionOf(i.check)), [all]);
  const prefix = useMemo(() => splunkHomeUrl().replace(/\/app\/launcher\/home$/, ""), []);
  const multiStack = catalog.bundle.instances.length > 1;
  const f = {
    status: params.get("status") ?? "",
    check: params.get("check") ?? "",
    // "area" is what links used before the filter was named Object type.
    area: params.get("type") ?? params.get("area") ?? "",
    app: params.get("app") ?? "",
    owner: params.get("owner") ?? "",
    splunkOwner: params.get("splunkOwner") ?? "",
    team: params.get("team") ?? "",
    instance: params.get("instance") ?? "",
    text: params.get("q") ?? "",
    /** A Health page area (data, searches, ...), as the Health page's Area filter. */
    section: params.get("section") ?? "",
  };
  const onlyNew = params.get("new") === "1";
  const filterKey = JSON.stringify(f);
  // The text each finding is searched in, worked out in the background once the page shows.
  useEffect(() => runSliced(prepareFindingText(all)).cancel, [all]);
  // Every filter but status: one pass per change. Typing more of the same text narrows what
  // matched before rather than every finding again.
  const previous = useRef<{ all: Item[]; rest: string; text: string; list: Item[] } | null>(null);
  const anyStatusAll = useMemo(() => {
    const g = { ...f, status: "" };
    const rest = JSON.stringify({ ...g, text: "" }), text = g.text.trim().toLowerCase();
    const p = previous.current;
    const list = filterFindings(p && p.all === all && p.rest === rest && text.startsWith(p.text) ? p.list : all, g);
    previous.current = { all, rest, text, list };
    return g.section ? list.filter((x) => sectionOf(x.check) === g.section) : list;
  }, [all, filterKey]); // eslint-disable-line react-hooks/exhaustive-deps
  // What the status and "new only" tiles count, and the findings that pass every filter.
  const anyStatus = useMemo(() => (onlyNew ? anyStatusAll.filter((x) => x.isNew) : anyStatusAll), [anyStatusAll, onlyNew]);
  const anyNew = useMemo(() => (f.status ? anyStatusAll.filter((x) => x.status === f.status) : anyStatusAll), [anyStatusAll, f.status]);
  const shown = useMemo(() => (onlyNew ? anyNew.filter((x) => x.isNew) : anyNew), [anyNew, onlyNew]);
  const counts = useMemo(() => {
    const critical = anyStatus.filter((x) => x.status === "critical").length;
    return {
      critical,
      warning: anyStatus.length - critical,
      isNew: anyNew.filter((x) => x.isNew).length,
      objects: new Set(shown.map((x) => x.entity.id)).size,
    };
  }, [anyStatus, anyNew, shown]);
  // Choices for the filters, from every finding (worked out once, not on each keystroke).
  const choices = useMemo(() => {
    const uniq = (xs: Iterable<string>) => [...new Set(xs)].sort((a, b) => inOrder(a, b));
    const checks = new Set<string>(), types = new Set<string>(), apps = new Set<string>(), owners = new Set<string>(), teams = new Set<string>();
    let ownerless = false, teamless = false, appless = false;
    for (const x of all) {
      checks.add(x.check);
      types.add(typeGroup(x.entity.type));
      if (x.entity.app) apps.add(x.entity.app); else appless = true;
      const o = splunkOwner(x.entity);
      if (!o) ownerless = true; else owners.add(o);
      const t = findingTeams(x.entity);
      if (!t.length) teamless = true;
      for (const y of t) teams.add(y);
    }
    return {
      checks: [...checks].sort((a, b) => inOrder(checkTitle(a), checkTitle(b))),
      types: uniq(types),
      apps: [...uniq(apps).map((x): [string, string] => [x, x]), ...(appless ? [[NO_OWNER, "No app"] as [string, string]] : [])],
      owners: [...uniq(owners).map((o): [string, string] => [o, o]), ...(ownerless ? [[NO_OWNER, "No owner"] as [string, string]] : [])],
      teams: teams.size ? [...uniq(teams).map((o): [string, string] => [o, o]), ...(teamless ? [[NO_OWNER, "No team"] as [string, string]] : [])] : [],
    };
  }, [all]);
  const hasSince = useMemo(() => raw.some((x) => !!x.since), [raw]);
  const hasTeams = useMemo(() => raw.some((x) => findingTeams(x.entity).length > 0), [raw]);
  const printing = usePrinting();
  const set = (key: string, value: string) =>
    setParams((p) => {
      const next = new URLSearchParams(p);
      if (value) next.set(key, value);
      else next.delete(key);
      if (key === "type") next.delete("area");
      return next;
    });
  const clearAll = () => setParams((p) => { const n = new URLSearchParams(p); for (const k of ["status", "check", "type", "area", "section", "app", "owner", "splunkOwner", "team", "instance", "q", "new"]) n.delete(k); return n; });

  const columns: Column<Item>[] = useMemo(() => {
    const instanceName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
    return [
      { label: "Severity", value: (x) => (x.status === "critical" ? 0 : 1), csv: (x) => (x.status === "critical" ? "Critical" : "Warning"), render: (x) => <StatusLabel status={x.status} /> },
      { label: "Finding", className: "findings-check", value: (x) => checkTitle(x.check), render: (x) => (
        // The finding's name opens it on the Health page (one link, not a repeated "on the Health page").
        <><Link to={`/health?check=${encodeURIComponent(x.check)}&object=${encodeURIComponent(x.entity.id)}`} title="Open this finding on the Health page">{checkTitle(x.check)}<span className="visually-hidden"> on the Health page</span></Link>{x.isNew && <> <NewBadge /></>}</>
      ) },
      {
        label: "Object",
        className: "findings-object",
        value: (x) => x.entity.displayName ?? x.entity.name,
        render: (x) => (
          <>
            <span className="muted rel-type">{typeLabel(x.entity.type)}</span>{" "}
            <Link to={entityPath(x.entity.id)}>{x.entity.displayName ?? x.entity.name}</Link>
          </>
        ),
      },
      { label: "Detail", className: "findings-detail", value: (x) => x.message, render: (x) => (
        <>{x.message}
          <RemedyBox item={x} webUrl={webUrlOf(catalog.bundle, x.entity)} inSplunk={IN_SPLUNK} prefix={prefix} />
          <AckControl compact item={x} canWrite={canWrite} onSave={(st, d, n) => save(x, st, d, n)} onRemove={remove} /></>
      ) },
      // ISO times sort oldest first: the findings left longest.
      ...(hasSince ? [{ label: "First seen", value: (x: Item) => x.since ?? "", render: (x: Item) => (x.since
        ? <Titled title={new Date(x.since).toLocaleString()}>{ago(x.since)}</Titled> : <span className="muted">—</span>) }] : []),
      { label: "App", className: "findings-app", value: (x) => x.entity.app ?? "" },
      { label: "Splunk owner", value: (x) => splunkOwner(x.entity) },
      { label: "Owning team", value: (x) => findingTeams(x.entity).join(", "), csvOnly: !hasTeams },
      ...(multiStack ? [{ label: "Stack", value: (x: Item) => instanceName(x.entity.instance) }] : []),
    ];
  }, [catalog, prefix, canWrite, save, remove, hasSince, multiStack, hasTeams]);

  const statusTile = (status: "critical" | "warning", n: number, label: string) => (
    <StatTile value={n.toLocaleString()} label={`${label}${n === 1 ? "" : "s"}`} severity={n ? status : undefined}
      active={f.status === status} onClick={() => set("status", f.status === status ? "" : status)} title="Show only these (again to show all)" />
  );
  return (
    <div className="stack">
      <div>
        <div className="title-row">
          <h1>Health findings</h1>
          <button type="button" className="btn btn-small" onClick={() => window.print()} title="Print or save as PDF: the findings shown, with how to fix each">Print report</button>
        </div>
        <p className="lede">
          Everything the catalog flagged, most severe first: data and scheduler problems, tokens, alerts, suppressions,
          routing, retention and acceleration (the catalog's own checks, not Enterprise Security findings). Each finding links to its object and says how to fix it.
          {canWrite ? " Accept or snooze a finding here or on the " : " The "}<Link to="/health">Health page</Link>
          {canWrite ? "." : " groups them by area, owner and app."}
        </p>
        {printing && shown.length > PRINT_MAX_FINDINGS && (
          <p className="small">This printed report shows the first {PRINT_MAX_FINDINGS.toLocaleString()} of {shown.length.toLocaleString()} findings, most severe first. Download the CSV for all of them.</p>
        )}
      </div>
      <StatTiles label="Findings at a glance">
        {statusTile("critical", counts.critical, "critical finding")}
        {statusTile("warning", counts.warning, "warning")}
        <StatTile value={shown.length.toLocaleString()} label={`finding${shown.length === 1 ? "" : "s"}`} note={`on ${counts.objects.toLocaleString()} object${counts.objects === 1 ? "" : "s"}`} title="Findings that match the filters, and the objects they are on" />
        {hasPrevious(catalog.bundle) && (
          <StatTile value={counts.isNew.toLocaleString()} label="new since the last build" note={(() => { const at = previousBuildAt(catalog.bundle); return at ? `previous build ${new Date(at).toLocaleString()}` : undefined; })()} active={onlyNew} onClick={() => set("new", onlyNew ? "" : "1")} />
        )}
        {handled > 0 && (
          <StatTile value={handled.toLocaleString()} label="acknowledged" note={showHandled ? "shown" : "hidden"} active={showHandled} onClick={() => set("acked", showHandled ? "" : "1")} title="Accepted or snoozed" />
        )}
      </StatTiles>
      <FilterBar
        label="Filter findings"
        count={{ shown: shown.length, total: all.length, noun: "finding", nouns: "findings" }}
        chips={[
          ...(f.status ? [{ key: "status", label: "Status", value: f.status === "critical" ? "Critical" : "Warning", onRemove: () => set("status", "") }] : []),
          ...(onlyNew ? [{ key: "new", label: "Only", value: "new since the last build", onRemove: () => set("new", "") }] : []),
          // An older link's combined owner (team, else Splunk owner).
          ...(f.owner ? [{ key: "owner", label: "Owner", value: f.owner === NO_OWNER ? "none" : f.owner, onRemove: () => set("owner", "") }] : []),
        ]}
        onClearAll={clearAll}
        fields={[
          { kind: "search", key: "q", label: "Contains", value: f.text, placeholder: "text, finding, object, app or owner", onChange: (v) => set("q", v) },
          { kind: "select", key: "check", label: FILTER.finding.label, value: f.check, options: choices.checks.map((c) => [c, checkTitle(c)]), allLabel: FILTER.finding.all, onChange: (v) => set("check", v) },
          { kind: "select", key: "section", label: FILTER.area.label, value: f.section, options: areaOptions, allLabel: FILTER.area.all, onChange: (v) => set("section", v) },
          { kind: "select", key: "type", label: FILTER.type.label, value: f.area, options: choices.types.map((x) => [x, x]), allLabel: FILTER.type.all, onChange: (v) => set("type", v) },
          { kind: "select", key: "splunkOwner", label: FILTER.owner.label, value: f.splunkOwner, options: choices.owners, allLabel: FILTER.owner.all, onChange: (v) => set("splunkOwner", v) },
          ...(choices.teams.length ? [{ kind: "select" as const, key: "team", label: FILTER.team.label, value: f.team, options: choices.teams, allLabel: FILTER.team.all, onChange: (v: string) => set("team", v) }] : []),
          { kind: "select", key: "app", label: FILTER.app.label, value: f.app, options: choices.apps, allLabel: FILTER.app.all, onChange: (v) => set("app", v) },
          ...(multiStack
            ? [{ kind: "select" as const, key: "instance", label: FILTER.stack.label, value: f.instance, options: catalog.bundle.instances.map((i): [string, string] => [i.id, i.name ?? i.id]), allLabel: FILTER.stack.all, onChange: (v: string) => set("instance", v) }]
            : []),
        ]}
      />
      <DataTable
        rows={shown}
        columns={columns}
        rowKey={(x) => `${x.entity.id}|${x.check}`}
        className="mini-table findings-table"
        csvName="delvecat-findings.csv"
        sortParam="sort"
        count={false} // the filter bar above says how many
        printMax={PRINT_MAX_FINDINGS}
        empty={all.length ? <NoMatches noun="finding" onClear={clearAll} /> : <p className="muted">Nothing flagged: every object passed its checks.</p>}
      />
    </div>
  );
}
