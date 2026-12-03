import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import { useCatalog } from "../lib/CatalogContext";
import { AckControl, NewBadge, RemedyBox, webUrlOf } from "../components/HealthParts";
import { ackStore, type Ack, type AckState } from "../lib/acks";
import { checkTitle, filterFindings, findings } from "../lib/findings";
import { hasPrevious, items as healthItems, withAcks, type Item } from "../lib/healthView";
import { IN_SPLUNK, splunkHomeUrl } from "../lib/splunkSource";
import { typeGroup, typeLabel } from "../lib/labels";
import { StatusLabel } from "./HealthPage";
import { useHistoryParams } from "../lib/urlState";
import { StatTile, StatTiles } from "../components/StatTile";
import { FilterBar } from "../components/FilterBar";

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
  const save = async (x: Item, state: AckState, days: number | undefined, note: string) => {
    const until = days ? new Date(Date.now() + days * 86400000).toISOString() : undefined;
    const ack = await store.save({ entity: x.entity.id, check: x.check, state, until, status: x.status, note: note || undefined });
    setKept((k) => new Set(k).add(`${x.entity.id}|${x.check}`));
    setAcks((a) => [...a.filter((y) => y._key !== ack._key), ack]);
  };
  const remove = async (ack: Ack) => {
    await store.remove(ack._key);
    setAcks((a) => a.filter((y) => y._key !== ack._key));
  };
  const ackMap = useMemo(() => new Map(acks.map((a) => [`${a.entity}\u0000${a.check}`, a])), [acks]);
  const showHandled = params.get("acked") === "1";
  // Same order as findings(): most severe first, then by finding and object.
  const order = useMemo(() => new Map(findings(catalog.entities).map((x, i) => [`${x.entity.id}|${x.check}`, i])), [catalog]);
  // Ranked once per finding, then sorted on the rank (a key built per comparison took seconds
  // with 160,000 findings); acknowledging one then only re-marks findings.
  const raw = useMemo(() => {
    const list = healthItems(catalog.entities, catalog.bundle, new Map());
    const rank = list.map((x) => order.get(`${x.entity.id}|${x.check}`) ?? 0);
    return list.map((x, i) => [rank[i], x] as const).sort((a, b) => a[0] - b[0]).map(([, x]) => x);
  }, [catalog, order]);
  const everything = useMemo(
    () => withAcks(raw, ackMap),
    [raw, ackMap],
  );
  const all = useMemo(() => everything.filter((x) => showHandled || !x.handled || kept.has(`${x.entity.id}|${x.check}`)), [everything, showHandled, kept]);
  const handled = everything.filter((x) => x.handled).length;
  const instanceName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const prefix = useMemo(() => splunkHomeUrl().replace(/\/app\/launcher\/home$/, ""), []);
  const f = {
    status: params.get("status") ?? "",
    check: params.get("check") ?? "",
    area: params.get("area") ?? "",
    app: params.get("app") ?? "",
    instance: params.get("instance") ?? "",
    text: params.get("q") ?? "",
  };
  const onlyNew = params.get("new") === "1";
  const shown = useMemo(() => filterFindings(all, f).filter((x) => !onlyNew || x.isNew), [all, f.status, f.check, f.area, f.app, f.instance, f.text, onlyNew]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (key: string, value: string) =>
    setParams((p) => {
      const next = new URLSearchParams(p);
      if (value) next.set(key, value);
      else next.delete(key);
      return next;
    });
  const uniq = (xs: string[]) => [...new Set(xs)].sort((a, b) => a.localeCompare(b));
  const checks = uniq(all.map((x) => x.check)).sort((a, b) => checkTitle(a).localeCompare(checkTitle(b)));
  const areas = uniq(all.map((x) => typeGroup(x.entity.type)));
  const apps = uniq(all.map((x) => x.entity.app ?? "").filter(Boolean));
  const critical = all.filter((x) => x.status === "critical").length;
  const owner = (x: Item) => x.entity.annotations?.owners?.join(", ") || x.entity.owner || "";

  const columns: Column<Item>[] = [
    { label: "Severity", value: (x) => (x.status === "critical" ? 0 : 1), render: (x) => <StatusLabel status={x.status} /> },
    { label: "Finding", value: (x) => checkTitle(x.check), render: (x) => (
      <>{checkTitle(x.check)}{x.isNew && <> <NewBadge /></>}
        <div><Link className="small" to={`/health?check=${encodeURIComponent(x.check)}&q=${encodeURIComponent(x.entity.displayName ?? x.entity.name)}`}>on the Health page</Link></div></>
    ) },
    {
      label: "Object",
      value: (x) => x.entity.displayName ?? x.entity.name,
      render: (x) => (
        <>
          <span className="muted rel-type">{typeLabel(x.entity.type)}</span>{" "}
          <Link to={entityPath(x.entity.id)}>{x.entity.displayName ?? x.entity.name}</Link>
        </>
      ),
    },
    { label: "Detail", value: (x) => x.message, render: (x) => (
      <>{x.message}
        <RemedyBox item={x} webUrl={webUrlOf(catalog.bundle, x.entity)} inSplunk={IN_SPLUNK} prefix={prefix} />
        <AckControl compact item={x} canWrite={canWrite} onSave={(st, d, n) => save(x, st, d, n)} onRemove={remove} /></>
    ) },
    { label: "App", value: (x) => x.entity.app ?? "" },
    { label: "Owner", value: owner },
    ...(catalog.bundle.instances.length > 1 ? [{ label: "Instance", value: (x: Item) => instanceName(x.entity.instance) }] : []),
  ];

  const objectCount = new Set(all.map((x) => x.entity.id)).size;
  return (
    <div className="stack">
      <div>
        <div className="title-row">
          <h1>Findings</h1>
          <button type="button" className="btn btn-small" onClick={() => window.print()} title="Print or save as PDF: the findings shown, with how to fix each">Print report</button>
        </div>
        <p className="lede">
          Everything the catalog flagged, most severe first: data and scheduler problems, tokens, alerts, suppressions,
          routing, retention and acceleration. Each finding links to its object and says how to fix it.
          {canWrite ? " Accept or snooze a finding here or on the " : " The "}<Link to="/health">Health page</Link>
          {canWrite ? "." : " groups them by area, owner and app."}
        </p>
      </div>
      <StatTiles label="Findings at a glance">
        <StatTile value={critical.toLocaleString()} label={`critical finding${critical === 1 ? "" : "s"}`} severity={critical ? "critical" : undefined}
          active={f.status === "critical"} onClick={() => set("status", f.status === "critical" ? "" : "critical")} title="Show only these (again to show all)" />
        <StatTile value={(all.length - critical).toLocaleString()} label={`warning${all.length - critical === 1 ? "" : "s"}`} severity={all.length - critical ? "warning" : undefined}
          active={f.status === "warning"} onClick={() => set("status", f.status === "warning" ? "" : "warning")} title="Show only these (again to show all)" />
        <StatTile value={all.length.toLocaleString()} label={`finding${all.length === 1 ? "" : "s"}`} note={`on ${objectCount.toLocaleString()} object${objectCount === 1 ? "" : "s"}`} title="Findings shown on this page, and the objects they are on" />
        {hasPrevious(catalog.bundle) && (
          <StatTile value={all.filter((x) => x.isNew).length.toLocaleString()} label="new since the last build" active={params.get("new") === "1"} onClick={() => set("new", params.get("new") === "1" ? "" : "1")} />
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
          ...(params.get("new") === "1" ? [{ key: "new", label: "Only", value: "new since the last build", onRemove: () => set("new", "") }] : []),
        ]}
        onClearAll={() => setParams((p) => { const n = new URLSearchParams(p); for (const k of ["status", "check", "area", "app", "instance", "q", "new"]) n.delete(k); return n; })}
        fields={[
          { kind: "search", key: "q", label: "Contains", value: f.text, placeholder: "text, object or owner", onChange: (v) => set("q", v) },
          { kind: "select", key: "check", label: "Finding", value: f.check, options: checks.map((c) => [c, checkTitle(c)]), allLabel: "All findings", onChange: (v) => set("check", v) },
          { kind: "select", key: "area", label: "Area", value: f.area, options: areas.map((x) => [x, x]), allLabel: "All areas", onChange: (v) => set("area", v) },
          { kind: "select", key: "app", label: "App", value: f.app, options: apps.map((x) => [x, x]), allLabel: "All apps", onChange: (v) => set("app", v) },
          ...(catalog.bundle.instances.length > 1
            ? [{ kind: "select" as const, key: "instance", label: "Stack", value: f.instance, options: catalog.bundle.instances.map((i): [string, string] => [i.id, i.name ?? i.id]), allLabel: "All stacks", onChange: (v: string) => set("instance", v) }]
            : []),
        ]}
      />
      <DataTable
        rows={shown}
        columns={columns}
        rowKey={(x) => `${x.entity.id}|${x.check}`}
        csvName="delvecat-findings.csv"
        empty={<p className="muted">{all.length ? "No finding matches these filters." : "Nothing flagged: every object passed its checks."}</p>}
      />
    </div>
  );
}
