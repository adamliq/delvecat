import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { flowNeighbours } from "./flowGraph";
import { collectKind, dataFlow, flowSankey, hecEventsPerDay, overviewIndexes, trace, type DataFlowModel, type FlowIndex } from "./dataFlow";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties } as unknown as Entity;
};
const week = (n: number) => ({ start: "2026-11-01", counts: Array(14).fill(n) });

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [
    ent("s:index:os", { observed: { dailyEvents: week(1000) } }),
    ent("s:index:unread", { observed: { dailyEvents: week(50) } }),
    ent("s:index:empty"),
    ent("s:sourcetype:linux_secure", { observed: { eventsByIndex: { os: 300 } } }),
    ent("s:sourcetype:syslog", { observed: { eventsByIndex: { os: 700 } } }),
    ent("s:input:monitor", { kind: "monitor" }),
    ent("s:input:hec", { kind: "http" }),
    ent("s:host:web01"),
    ent("s:savedSearch:failed_logins"),
    ent("s:dashboard:ops"),
    ent("s:transform:drop_debug", { DEST_KEY: "queue", FORMAT: "nullQueue" }),
  ],
  edges: [
    { from: "s:sourcetype:linux_secure", to: "s:index:os", type: "feeds" },
    { from: "s:sourcetype:syslog", to: "s:index:os", type: "feeds" },
    { from: "s:input:monitor", to: "s:index:os", type: "feeds" },
    { from: "s:input:monitor", to: "s:sourcetype:linux_secure", type: "feeds" },
    { from: "s:input:hec", to: "s:sourcetype:syslog", type: "feeds" },
    { from: "s:host:web01", to: "s:index:os", type: "feeds" },
    { from: "s:savedSearch:failed_logins", to: "s:sourcetype:linux_secure", type: "reads" },
    { from: "s:dashboard:ops", to: "s:index:os", type: "reads" },
    { from: "s:dashboard:ops", to: "s:index:empty", type: "reads" },
    { from: "s:sourcetype:syslog", to: "s:transform:drop_debug", type: "uses" },
  ],
} as unknown as CatalogBundle;

const catalog = new Catalog(bundle);
const model = dataFlow(catalog);

describe("data flow", () => {
  it("kinds of collection", () => {
    expect(collectKind(ent("s:input:x", { kind: "WinEventLog" }))).toBe("windows");
    expect(collectKind(ent("s:input:x", { kind: "aws_cloudtrail", modular: true }))).toBe("addons");
    expect(collectKind(ent("s:dbInput:x"))).toBe("dbconnect");
    expect(collectKind(ent("s:dashboard:x"))).toBe("summary");
  });

  it("indexes by volume, with sourcetype shares, collectors, readers and problems", () => {
    const [os, unread, empty] = model.indexes;
    expect([os.index.name, os.perDay, unread.index.name, empty.index.name]).toEqual(["os", 1000, "unread", "empty"]);
    expect(os.sourcetypes.map((s) => [s.st.name, s.perDay, s.collect])).toEqual([["syslog", 700, "hec"], ["linux_secure", 300, "files"]]);
    expect([os.hosts, [...os.collectors.keys()]]).toEqual([1, ["files"]]);
    // A search reading a sourcetype reads the indexes it is in.
    expect([...os.readers.keys()].sort()).toEqual(["dashboards", "savedSearches"]);
    expect([os.problems, unread.problems, empty.problems]).toEqual([[], ["unread"], ["empty"]]);
    expect(model.routing.map((r) => [r.transform.name, r.drops, r.sourcetypes.map((s) => s.name)])).toEqual([["drop_debug", true, ["syslog"]]]);
  });

  it("flows from collection to readers, with unread data ending in Not read", () => {
    const f = flowSankey(model.indexes);
    const v = (a: string, b: string) => f.links.find((l) => l.from === a && l.to === b)?.value;
    expect(v("0:HTTP Event Collector", "1:syslog")).toBe(700);
    expect(v("2:os", "3:Dashboards")).toBe(500);
    expect(v("2:unread", "3:Not read")).toBe(50);
  });

  it("traces an index both ways", () => {
    const t = trace(catalog, model, catalog.byId.get("s:index:os")!);
    expect(t.upstream.map((g) => g.label).sort()).toEqual(["Files (monitor)", "Hosts", "Sourcetypes"]);
    expect(t.downstream.map((g) => g.label).sort()).toEqual(["Dashboards", "Saved searches and reports"]);
  });
});

describe("overview counts", () => {
  it("leave internal indexes out, as the index list does by default", () => {
    const fi = (name: string, internal: boolean, problems: FlowIndex["problems"]) =>
      ({ index: ent(`s:index:${name}`), internal, problems }) as unknown as FlowIndex;
    const m = { indexes: [
      fi("_internal", true, ["empty"]),
      fi("_audit", true, []),
      fi("web", false, ["empty"]),
      fi("os", false, ["unread"]),
      fi("main", false, []),
    ] } as unknown as DataFlowModel;
    const o = overviewIndexes(m);
    expect(o.own.map((i) => i.index.name)).toEqual(["web", "os", "main"]);
    expect(o.empty.map((i) => i.index.name)).toEqual(["web"]);
    expect(o.unread.map((i) => i.index.name)).toEqual(["os"]);
  });
  it("of the test bundle", () => {
    const o = overviewIndexes(model);
    expect([o.own.length, o.unread.length, o.empty.length]).toEqual([3, 1, 1]);
  });
});

describe("hosts linked to the sourcetypes they send", () => {
  const linked = new Catalog({
    ...bundle,
    edges: [...(bundle.edges as unknown[]), { from: "s:host:web01", to: "s:sourcetype:linux_secure", type: "feeds" }],
  } as unknown as CatalogBundle);
  const m = dataFlow(linked);

  it("leave the index view as it was", () => {
    const os = m.indexes[0];
    expect(os.sourcetypes.map((s) => [s.st.name, s.perDay, s.collect])).toEqual([["syslog", 700, "hec"], ["linux_secure", 300, "files"]]);
    expect(os.hosts).toBe(1);
  });

  it("trace a host to its sourcetypes and what reads them, and a sourcetype to its hosts", () => {
    const host = trace(linked, m, linked.byId.get("s:host:web01")!);
    expect(host.downstream.map((g) => [g.label, g.items.map((x) => x.name).sort()])).toEqual(expect.arrayContaining([
      ["Sourcetypes", ["linux_secure"]],
      ["Saved searches and reports", ["failed_logins"]],
    ]));
    const st = trace(linked, m, linked.byId.get("s:sourcetype:linux_secure")!);
    expect(st.upstream.find((g) => g.label === "Hosts")?.items.map((x) => x.name)).toEqual(["web01"]);
  });
});

describe("data flow in slices", () => {
  it("works out the same model as at once, and keeps it", async () => {
    const { dataFlowInSlices, dataFlowReady } = await import("./dataFlow");
    const slow = new Catalog(bundle as unknown as CatalogBundle);
    expect(dataFlowReady(slow)).toBeUndefined();
    const [a, b] = await Promise.all([dataFlowInSlices(slow), dataFlowInSlices(slow)]);
    expect(a).toBe(b);
    expect(dataFlowReady(slow)).toBe(a);
    expect(dataFlow(slow)).toBe(a);
    expect(a).toEqual(dataFlow(new Catalog(bundle as unknown as CatalogBundle)));
  });
});

describe("HEC tokens' counts", () => {
  const tok = (id: string, index: string | undefined, events: number) =>
    ({ ...ent(`s:input:${id}`, { kind: "http", ...(index ? { index } : {}) }), usage: { hecEvents: events, hecWindow: "-30d" } }) as Entity;
  it("counts a token for its default index only, beside the index's own count", () => {
    const fire = tok("firehose", "aws", 3000), k8s = tok("k8s", undefined, 300000);
    const c = new Catalog({ ...bundle, entities: [...bundle.entities, ent("s:index:aws"), ent("s:index:os"), fire, k8s],
      edges: [...bundle.edges, { from: fire.id, to: "s:index:aws", type: "feeds" }, { from: k8s.id, to: "s:index:os", type: "feeds" }] } as CatalogBundle);
    const flow = dataFlow(c);
    const aws = flow.indexes.find((i) => i.index.name === "aws")!;
    expect(aws.perDay).toBe(0);
    expect(aws.hecPerDay).toBe(100);
    expect(aws.problems).not.toContain("empty");
    // Allowed to write to os, but its default index is main: not counted for os.
    expect(flow.indexes.find((i) => i.index.name === "os")!.hecPerDay).toBeUndefined();
    expect(hecEventsPerDay([fire, k8s])).toBe(10100);
    expect(hecEventsPerDay([fire, k8s], "main")).toBe(10000);
  });
  it("flags tokens that say they indexed ten times what the index counts", () => {
    const big = tok("big", "aws", 300000);
    const c = new Catalog({ ...bundle, entities: [...bundle.entities, ent("s:index:aws"), big],
      edges: [...bundle.edges, { from: big.id, to: "s:index:aws", type: "feeds" }] } as CatalogBundle);
    expect(dataFlow(c).indexes.find((i) => i.index.name === "aws")!.problems).toContain("hecMismatch");
  });
});

describe("Edge and Ingest Processor pipelines", () => {
  const b = {
    schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
    entities: [
      ent("s:index:wineventlog", { observed: { dailyEvents: week(100) } }),
      ent("s:index:security"),
      ent("s:sourcetype:WinEventLog:Security"),
      ent("s:dmPipeline:normalize", { runtime: "INGEST", published: true, pipelineDetail: { spl2: '$pipeline = | from $source | where sourcetype == "x" | into $destination;', destination: { name: "main_indexer" } } }),
      ent("s:dmPipeline:reroute", { runtime: "EDGE", published: false, pipelineDetail: { spl2: '$pipeline = | from $source | eval index = "security" | into $destination;' } }),
    ],
    edges: [
      { from: "s:sourcetype:WinEventLog:Security", to: "s:index:wineventlog", type: "feeds" },
      { from: "s:dmPipeline:normalize", to: "s:sourcetype:WinEventLog:Security", type: "reads" },
      { from: "s:dmPipeline:reroute", to: "s:sourcetype:WinEventLog:Security", type: "reads" },
    ],
  } as unknown as CatalogBundle;

  it("are routing steps: what they read, where they send, whether they filter", () => {
    const c = new Catalog(b);
    const m = dataFlow(c);
    const [normalize, reroute] = m.pipelines;
    expect(normalize.pipeline.name).toBe("normalize");
    expect(normalize.processor).toBe("Ingest Processor");
    expect(normalize.filters).toBe(true);
    expect(normalize.destination).toBe("main_indexer");
    expect(normalize.toIndexes.map((i) => i.name)).toEqual(["wineventlog"]);
    expect(reroute.processor).toBe("Edge Processor");
    expect(reroute.published).toBe(false);
    // The index its SPL2 sets, not the sourcetype's.
    expect(reroute.toIndexes.map((i) => i.name)).toEqual(["security"]);
    // Not counted as an unknown input of any index.
    expect(m.indexes.every((i) => !i.collectors.has("unknown"))).toBe(true);
  });

  it("show in the trace of a sourcetype and of the index they send to", () => {
    const c = new Catalog(b);
    const m = dataFlow(c);
    const st = trace(c, m, c.byId.get("s:sourcetype:WinEventLog:Security")!);
    expect(st.downstream.find((g) => g.label === "Edge and Ingest Processor pipelines")?.items.length).toBe(2);
    const ix = trace(c, m, c.byId.get("s:index:security")!);
    expect(ix.upstream.find((g) => g.label === "Edge and Ingest Processor pipelines")?.items.map((x) => x.name)).toEqual(["reroute"]);
  });

  it("link to the indexes they send to in the flow graph, both ways", () => {
    const c = new Catalog(b);
    const out = flowNeighbours(c, "s:dmPipeline:reroute").filter((n) => n.link.kind === "sends to").map((n) => n.entity.name);
    expect(out).toEqual(["security"]);
    const into = flowNeighbours(c, "s:index:security").filter((n) => n.link.kind === "sends to").map((n) => n.entity.name);
    expect(into).toEqual(["reroute"]);
  });
});
