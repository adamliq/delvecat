import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { EntitySearch, FACETS } from "./search";
import {
  changedSincePublished, fetchStaticPipelines, ipPipelinesValues, mergeImported, overviewByName, planImport, parsePipelineOverview, sourceTest, PIPELINE_OVERVIEW, pipelineSignature, pipelineStore, runtimeOf, withIngestPipelines,
  type IngestPipeline,
} from "./ingestPipelines";

// The shape Splunk Cloud's pipeline overview has.
const OVERVIEW = JSON.stringify({
  items: [
    {
      title: "f5:filter:nessus_scanning", name: "f5filternessus_scanning",
      description: "Filters Nessus scanning activity from f5 iRule events.",
      mimeType: "application/vnd.splunk.pipeline;runtime=cloud", mediaType: "application/vnd.splunk.pipeline;runtime=cloud",
      parent: "5a638688-e462-4bc9-a5df-31c60b148bef",
      createdAt: "2026-06-15T00:53:49Z", updatedAt: "2026-06-19T00:33:16Z",
      createdBy: "fred.flinstone@domain.com@@domain1", updatedBy: "fred.flinstone@domain.com@@domain1",
      id: "12c34798-e338-422e-bcd7-4ef35934575e",
      permissions: { owner: false, viewer: false, dataviewer: false, editor: false },
      publishedAt: "2026-06-15T00:54:00Z",
    },
    {
      title: "prod_network:clone_route:azure", name: "prod_networkclone_routeazure", description: "",
      mimeType: "application/vnd.splunk.pipeline;runtime=cloud", mediaType: "application/vnd.splunk.pipeline;runtime=cloud",
      parent: "5a638688-e462-4bc9-a5df-31c60b148bef",
      createdAt: "2026-11-13T05:34:58Z", updatedAt: "2026-11-17T01:23:09Z",
      createdBy: "fred.flinstone@domain.com@@domain1", updatedBy: "fred.flinstone@domain.com@@domain1",
      id: "15cae202-f98d-4415-a3a5-ccf9b290454d",
      permissions: { owner: false, viewer: false, dataviewer: false, editor: false },
      publishedAt: "2026-11-17T01:23:09Z",
    },
  ],
  nextLink: null,
});
const F5 = "12c34798-e338-422e-bcd7-4ef35934575e";
const AZ = "15cae202-f98d-4415-a3a5-ccf9b290454d";

const saved = (text: string): IngestPipeline[] =>
  parsePipelineOverview(text).pipelines.map((p) => ({ ...p, by: "admin", at: "2026-12-08T00:00:00Z" }));

describe("reading the pipeline overview", () => {
  it("keeps id, title, name, description, runtime, dates and who; not folder or permissions", () => {
    const r = parsePipelineOverview(OVERVIEW);
    expect(r.problems).toEqual([]);
    expect(r.more).toBeUndefined();
    expect(r.pipelines).toEqual([
      {
        _key: `ippipe-${F5}`, kind: "ingestPipelineOverview", pipelineId: F5, title: "f5:filter:nessus_scanning", name: "f5filternessus_scanning",
        description: "Filters Nessus scanning activity from f5 iRule events.", runtime: "INGEST",
        createdAt: "2026-06-15T00:53:49Z", updatedAt: "2026-06-19T00:33:16Z", publishedAt: "2026-06-15T00:54:00Z",
        createdBy: "fred.flinstone@domain.com@@domain1", updatedBy: "fred.flinstone@domain.com@@domain1",
      },
      {
        _key: `ippipe-${AZ}`, kind: "ingestPipelineOverview", pipelineId: AZ, title: "prod_network:clone_route:azure", name: "prod_networkclone_routeazure",
        runtime: "INGEST", createdAt: "2026-11-13T05:34:58Z", updatedAt: "2026-11-17T01:23:09Z", publishedAt: "2026-11-17T01:23:09Z",
        createdBy: "fred.flinstone@domain.com@@domain1", updatedBy: "fred.flinstone@domain.com@@domain1",
      },
    ]);
    const kept = JSON.stringify(r);
    for (const gone of ["5a638688", "permissions", "dataviewer"]) expect(kept).not.toContain(gone);
  });

  it("says when a pipeline changed after it was published", () => {
    const [f5, az] = parsePipelineOverview(OVERVIEW).pipelines;
    expect(changedSincePublished(f5)).toBe(true);
    expect(changedSincePublished(az)).toBe(false);
  });

  it("reads the runtime from the media type", () => {
    expect(runtimeOf({ mediaType: "application/vnd.splunk.pipeline;runtime=cloud" })).toBe("INGEST");
    expect(runtimeOf({ mimeType: "application/vnd.splunk.pipeline; runtime=edge" })).toBe("EDGE");
    expect(runtimeOf({})).toBeUndefined();
  });

  it("reads a list or one pipeline, and says what it cannot read", () => {
    expect(parsePipelineOverview("not json").problems[0]).toMatch(/not JSON/);
    expect(parsePipelineOverview('{"items": []}').problems[0]).toMatch(/No pipelines/);
    expect(parsePipelineOverview('[{"id": "a", "title": "one"}]').pipelines.map((p) => p.title)).toEqual(["one"]);
    expect(parsePipelineOverview('{"id": "a", "title": "one"}').pipelines).toHaveLength(1);
    const r = parsePipelineOverview(JSON.stringify({
      items: [{ title: "no id" }, { id: "x" }, { id: "d", title: "dash", mediaType: "application/vnd.splunk.dashboard" }, 5],
      nextLink: "/next?page=2",
    }));
    expect(r.pipelines).toEqual([]);
    expect(r.problems).toEqual([
      "Item 1 (no id) has no id.",
      "Item 2 (x) has no title or name. A pipeline's detail export needs rootid or rootname on each file.",
      "Item 3 (dash) is not a pipeline (application/vnd.splunk.dashboard).",
      "Item 4 is not an object.",
    ]);
    expect(r.more).toBe(true);
  });

  it("keeps no email address in a title or description, and no key or secret", () => {
    const r = parsePipelineOverview(JSON.stringify({ items: [
      { id: "a", title: "owner jo@corp.example", description: "Ask fred.flinstone@domain.com@@domain1 first" },
      { id: "b", title: "b", description: "hec token=abc123" },
    ] }));
    expect(r.pipelines.map((p) => [p.title, p.description])).toEqual([["owner <user>", "Ask <user> first"], ["b", undefined]]);
    expect(r.problems[0]).toMatch(/key, secret or password; it was not kept/);
    expect(JSON.stringify(r)).not.toMatch(/@|abc123/);
  });
});

describe("in the catalog", () => {
  const built = { id: "acme:dmPipeline:f5filternessus_scanning", type: "dmPipeline", name: "f5filternessus_scanning", instance: "acme", product: "splunk", properties: { runtime: "INGEST", status: "APPLIED" } } as Entity;
  const st = { id: "acme:sourcetype:f5:irule", type: "sourcetype", name: "f5:irule", instance: "acme", product: "splunk" } as Entity;
  const bundle = (): CatalogBundle => withContentKey({
    schemaVersion: "0.2",
    generatedAt: "2026-12-08T00:00:00Z",
    instances: [{ id: "acme", name: "Acme", kind: "splunkCloud" }],
    entities: [built, st],
    edges: [{ from: built.id, to: st.id, type: "reads" }],
  } as never, "g1:abc");

  it("adds to the pipeline the build found and adds the others, found by title", () => {
    const list = saved(OVERVIEW);
    const b = withIngestPipelines(bundle(), list);
    expect(contentKey(b)).toBe(`g1:abc:ip${pipelineSignature(list)}`);
    const f5 = b.entities.find((e) => e.id === built.id)!;
    expect(f5.description).toBe("Filters Nessus scanning activity from f5 iRule events.");
    expect(f5.properties).toMatchObject({
      pipelineId: F5, status: "APPLIED", overviewTitle: "f5:filter:nessus_scanning", published: true, changedSincePublished: true, overviewImportedBy: "admin",
      pipelineCreatedBy: "fred.flinstone@domain.com@@domain1", pipelineUpdatedBy: "fred.flinstone@domain.com@@domain1",
    });
    const az = b.entities.find((e) => e.name === "prod_network:clone_route:azure")!;
    expect(az).toMatchObject({ id: "acme:dmPipeline:prod_network:clone_route:azure", instance: "acme", updatedAt: "2026-11-17T01:23:09Z" });
    expect(az.properties).toMatchObject({ pipelineId: AZ, runtime: "INGEST", published: true, importedFrom: PIPELINE_OVERVIEW });
    expect(az.properties).not.toHaveProperty("changedSincePublished");
    expect(b.entities).toHaveLength(3);
    // The build's relationships stay; both are found by their title.
    expect(new Catalog(b).edgesFrom(built.id)).toHaveLength(1);
    const s = new EntitySearch(b.entities, { type: FACETS.type });
    expect(s.query("nessus").results.map((e) => e.id)).toEqual([built.id]);
    expect(s.query("clone_route").results.map((e) => e.name)).toEqual(["prod_network:clone_route:azure"]);
  });

  it("matches by pipeline id first", () => {
    const other = { ...built, name: "renamed", properties: { pipelineId: AZ } } as Entity;
    const b = withIngestPipelines({ ...bundle(), entities: [other] }, saved(OVERVIEW));
    expect(b.entities.find((e) => e.id === other.id)!.properties).toMatchObject({ overviewTitle: "prod_network:clone_route:azure" });
    expect(b.entities.filter((e) => e.properties?.importedFrom === PIPELINE_OVERVIEW).map((e) => e.name)).toEqual(["f5:filter:nessus_scanning"]);
  });

  it("makes each ip_pipelines value the SPL2 sets an object the pipeline writes", () => {
    const spl2 = `$pipeline = | from $source\n    | eval ip_pipelines = "f5irulesyslogfilter"\n    | into $destination;`;
    const list = saved(OVERVIEW).map((p) => (p.pipelineId === F5 ? { ...p, detail: { spl2 } } : p));
    const b = withIngestPipelines(bundle(), list);
    const tag = b.entities.find((e) => e.type === "ipPipelines")!;
    expect(tag).toMatchObject({ id: "acme:ipPipelines:f5irulesyslogfilter", name: "f5irulesyslogfilter", instance: "acme" });
    expect(b.entities.find((e) => e.id === built.id)!.properties).toMatchObject({ ipPipelines: ["f5irulesyslogfilter"] });
    expect(b.edges).toContainEqual(expect.objectContaining({ from: built.id, to: tag.id, type: "writes" }));
    // Imported again without it, or removed: it goes.
    expect(withIngestPipelines(b, saved(OVERVIEW)).entities.some((e) => e.type === "ipPipelines")).toBe(false);
    const none = withIngestPipelines(b, []);
    expect(none.entities.some((e) => e.type === "ipPipelines")).toBe(false);
    expect(none.entities.find((e) => e.id === built.id)!.properties).not.toHaveProperty("ipPipelines");
  });

  it("links an Ingest Processor pipeline to the sourcetypes and indexes its SPL2 sets, and takes them off when imported again", () => {
    const asa = { id: "acme:sourcetype:cisco:asa", type: "sourcetype", name: "cisco:asa", instance: "acme", product: "splunk" } as Entity;
    const spl2 = `$pipeline = | from $source\n  | eval sourcetype = if(match(_raw, /%ASA-/), "cisco:asa", "cisco:other"), index = "netfw"\n  | into $destination;`;
    const list = saved(OVERVIEW).map((p) => (p.pipelineId === F5 ? { ...p, detail: { spl2 } } : p));
    const netfw = { id: "acme:index:netfw", type: "index", name: "netfw", instance: "acme", product: "splunk" } as Entity;
    const b = withIngestPipelines({ ...bundle(), entities: [built, st, asa, netfw] }, list);
    const f5 = b.entities.find((e) => e.id === built.id)!;
    expect(f5.properties).toMatchObject({ metadataChanges: { sourcetype: { to: ["cisco:asa", "cisco:other"] }, index: { to: ["netfw"] } } });
    expect(f5.properties).toMatchObject({ pipelineDetail: { linked: [{ to: asa.id, type: "writes" }, { to: netfw.id, type: "writes" }] } });
    // Only those the catalog has are linked; the other is listed.
    expect(b.edges.filter((x) => x.from === built.id && x.type === "writes").map((x) => x.to)).toEqual([asa.id, netfw.id]);
    const again = withIngestPipelines(b, saved(OVERVIEW));
    expect(again.entities.find((e) => e.id === built.id)!.properties).not.toHaveProperty("metadataChanges");
    expect(again.edges.some((x) => x.from === built.id && (x.to === asa.id || x.to === netfw.id))).toBe(false);
  });

  it("links what a pipeline sets only on its own stack when that stack has any of the kind", () => {
    const here = { id: "acme:index:netfw", type: "index", name: "netfw", instance: "acme", product: "splunk" } as Entity;
    const there = { id: "other:index:secure", type: "index", name: "secure", instance: "other", product: "splunk" } as Entity;
    const spl2 = `| eval index = if(a == "1", "secure", "netfw")`;
    const list = saved(OVERVIEW).map((p) => (p.pipelineId === F5 ? { ...p, detail: { spl2 } } : p));
    const b = withIngestPipelines({ ...bundle(), entities: [built, st, here, there] }, list);
    expect(b.edges.filter((x) => x.from === built.id && x.type === "writes").map((x) => x.to)).toEqual([here.id]);
  });

  it("leaves Edge Processor pipelines' changes out", () => {
    const spl2 = `| eval sourcetype = "cisco:asa"`;
    const list = saved(OVERVIEW).map((p) => (p.pipelineId === F5 ? { ...p, runtime: "EDGE", detail: { spl2 } } : p));
    const b = withIngestPipelines(bundle(), list);
    expect(b.entities.find((e) => e.id === built.id)!.properties).not.toHaveProperty("metadataChanges");
  });

  it("reads ip_pipelines values in either quote, once each", () => {
    expect(ipPipelinesValues(`| eval ip_pipelines = "a" | eval ip_pipelines='b' | eval ip_pipelines = "a"`)).toEqual(["a", "b"]);
    expect(ipPipelinesValues("| eval x = 1")).toEqual([]);
    expect(ipPipelinesValues(undefined)).toEqual([]);
  });

  it("replaces pipelines added before and takes them away when removed", () => {
    const once = withIngestPipelines(bundle(), saved(OVERVIEW));
    const none = withIngestPipelines(once, []);
    expect(none.entities).toHaveLength(2);
    const f5 = none.entities.find((e) => e.id === built.id)!;
    // What the overview says goes; its id and creation date, facts about the pipeline, stay.
    expect(f5.properties).toEqual({ runtime: "INGEST", status: "APPLIED", pipelineId: F5, created: "2026-06-15T00:53:49Z" });
    expect(f5.description).toBeUndefined();
    const plain = bundle();
    expect(withIngestPipelines(plain, [])).toBe(plain);
  });
});

describe("kept in the Splunk app", () => {
  it("saves what the overview says in the app's own collection, and removes only imported pipelines", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "admin" } }] }));
      return new Response("[]");
    };
    const store = pipelineStore(fetchFn);
    await store.save(parsePipelineOverview(OVERVIEW).pipelines);
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(post.url).toContain("/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/batch_save");
    const docs = JSON.parse(String(post.init!.body)) as Record<string, unknown>[];
    expect(Object.keys(docs[0]).sort()).toEqual(["_key", "at", "by", "createdAt", "createdBy", "description", "kind", "name", "pipelineId", "publishedAt", "runtime", "title", "updatedAt", "updatedBy"]);
    expect(String(post.init!.body)).not.toMatch(/5a638688|permissions/);
    await expect(store.remove("aztenant-x")).rejects.toThrow(/Not an imported pipeline/);
    await store.remove(`ippipe-${F5}`);
    expect(calls.at(-1)!.init?.method).toBe("DELETE");
  });
});

// The shape of Splunk Cloud's pipeline detail export (its files, by pipeline).
const DETAIL = JSON.stringify([
  { rootname: "f5filternessus_scanning", rootid: F5, id: "a1", status: 428, filetype: "application/vnd.splunk.pipeline;runtime=cloud",
    body: { code: "precondition-required", message: "file has not been uploaded yet" } },
  { rootname: "f5filternessus_scanning", rootid: F5, id: "a2", status: 0, filetype: "application/vnd.splunk.search-module",
    body: "/* filter f5, ask ops@example.com */\r\n$pipeline = | from $source | where match(_raw, /^(<\\d+>|\\w{3}\\s+\\d{1,2})/)\n| into $destination;" },
  { rootname: "f5filternessus_scanning", rootid: F5, id: "a3", status: 0, filetype: "application/vnd.splunk.search-module-properties",
    body: {
      configuration: {
        preview: { source: { id: "/shared.pipelines/f5_irules_", kind: "Sampledata", metadata: { partition: "match(sourcetype, /^f5:.+:irule$/)", max_events: 1000 } } },
        production: { destination: { name: "splunk_indexer", namespace: "splunk.gdi.cp" }, source: [{ field: "sourcetype", operator: "MATCH", values: ["/^f5:.+:(irule|syslog)$/"] }] },
      },
      globalTimeRange: { earliest: "-30m@m", latest: "now" },
      parameters: { destination: "log_sink", metrics_destination: "metric_sink", source: "log_source", secret: "token=abc" },
      runtimeProfile: "ingestProcessor", version: "9.3",
    } },
]);

describe("importing many pipelines", () => {
  const overview = (n: number, from = 0) => JSON.stringify({ items: Array.from({ length: n }, (_, k) => {
    const i = k + from;
    return { id: `p-${i}`, title: `team:filter:pipeline_${i}`, name: `teamfilterpipeline_${i}`, mediaType: "application/vnd.splunk.pipeline;runtime=cloud" };
  }) });
  const stored = (raw: string) => parsePipelineOverview(raw).pipelines.map((p) => ({ ...p, kind: "ingestPipelineOverview" }) as unknown as IngestPipeline);

  it("plans ten thousand onto ten thousand quickly, and still finds details kept on their own by name", () => {
    // Details imported first, by a name only (no overview yet): kept on their own.
    const detail = JSON.stringify([{ rootname: "teamfilterpipeline_9999", rootid: "unknown-id", status: 0, filetype: "application/vnd.splunk.search-module", body: "$pipeline = | from $source | into $destination;" }]);
    const alone = parsePipelineOverview(detail).pipelines;
    expect(alone[0].detailOnly).toBe(true);
    const before = [...stored(overview(10000)), { ...alone[0], kind: "ingestPipelineOverview" } as unknown as IngestPipeline];
    const t = performance.now();
    const plan = planImport(parsePipelineOverview(overview(10000)).pipelines, before);
    expect(performance.now() - t).toBeLessThan(1500);
    expect(plan.save).toHaveLength(10000);
    expect(plan.save.find((p) => p.pipelineId === "p-9999")?.detail?.spl2).toMatch(/\$pipeline/);
    expect(plan.remove).toEqual([alone[0]._key]);
  });
});

describe("the pipeline detail export", () => {
  it("goes with the overview whose title or name is its rootname, when the ids differ", () => {
    const overview = parsePipelineOverview(OVERVIEW).pipelines;
    const at = { by: "admin", at: "2026-12-08T00:00:00Z" };
    const other = (rootname: string) => JSON.stringify((JSON.parse(DETAIL) as Record<string, unknown>[]).map((f) => ({ ...f, rootid: "another-id", rootname })));
    for (const rootname of ["f5:filter:nessus_scanning", "F5:Filter:Nessus_Scanning", "f5filternessus_scanning"]) {
      // Details after the overview: added to it, under the overview's key and id.
      const after = planImport(parsePipelineOverview(other(rootname)).pipelines, overview.map((p) => ({ ...p, ...at })));
      expect(after.remove).toEqual([]);
      expect(after.save).toHaveLength(1);
      expect(after.save[0]).toMatchObject({ _key: `ippipe-${F5}`, pipelineId: F5, title: "f5:filter:nessus_scanning" });
      expect(after.save[0].detailOnly).toBeUndefined();
      expect(after.save[0].detail?.spl2).toMatch(/\$pipeline/);
      // Both in one import, details first.
      const both = planImport([...parsePipelineOverview(other(rootname)).pipelines, ...overview], []);
      expect(both.save.map((p) => p._key).sort()).toEqual(overview.map((p) => p._key).sort());
      expect(both.save.find((p) => p.pipelineId === F5)?.detail?.spl2).toMatch(/\$pipeline/);
      // Details before the overview: kept on their own, then moved to the overview and the old copy removed.
      const alone = parsePipelineOverview(other(rootname)).pipelines.map((p) => ({ ...p, ...at }));
      const later = planImport(overview, alone);
      expect(later.remove).toEqual(["ippipe-another-id"]);
      expect(later.save.find((p) => p.pipelineId === F5)?.detail?.spl2).toMatch(/\$pipeline/);
      expect(later.save.some((p) => p._key === "ippipe-another-id")).toBe(false);
    }
  });

  it("is not matched by a name two overviews share, or by none", () => {
    const two = [{ _key: "a", title: "dup" }, { _key: "b", title: "dup" }];
    expect(overviewByName("dup", two)).toBeUndefined();
    expect(overviewByName("nothing", two)).toBeUndefined();
    expect(overviewByName("x:y", [{ _key: "a", title: "x:y" }, { _key: "b", title: "xy" }])).toBe("a");
    expect(overviewByName("other", [{ _key: "a", title: "t", name: "other" }])).toBe("a");
    const detail = parsePipelineOverview(JSON.stringify([{ rootname: "dup", rootid: "d1", status: 0, filetype: "application/vnd.splunk.search-module", body: "$pipeline = | from $source | into $destination;" }])).pipelines;
    const plan = planImport(detail, two.map((o, i) => ({ ...o, kind: "ingestPipelineOverview", pipelineId: `p${i}`, by: "admin", at: "2026-12-08T00:00:00Z" }) as IngestPipeline));
    expect(plan.save.map((p) => p._key)).toEqual(["ippipe-d1"]);
    expect(plan.remove).toEqual([]);
  });

  it("is read in other shapes: any key case, PowerShell's value wrapper, one file, a BOM, an odd item", () => {
    const files = JSON.parse(DETAIL) as Record<string, unknown>[];
    const upper = files.map(({ rootname, rootid, filetype, ...rest }) => ({ RootName: rootname, RootId: rootid, FileType: filetype, ...rest }));
    const spl2Of = (raw: string) => parsePipelineOverview(raw).pipelines[0]?.detail?.spl2 ?? "";
    for (const raw of [
      JSON.stringify(upper),
      JSON.stringify({ value: files, Count: files.length }),
      JSON.stringify(files[1]),
      "\uFEFF" + DETAIL,
      JSON.stringify([...files, { note: "exported by hand" }]),
    ]) {
      expect(spl2Of(raw)).toMatch(/^\/\* filter f5/);
      expect(parsePipelineOverview(raw).pipelines[0]).toMatchObject({ pipelineId: F5, detailOnly: true });
    }
  });

  it("matches by name when the files have no rootid, and says what is missing", () => {
    const files = (JSON.parse(DETAIL) as Record<string, unknown>[]).map(({ rootid: _r, ...rest }) => rest);
    expect(parsePipelineOverview(JSON.stringify(files)).pipelines[0]).toMatchObject({ pipelineId: "f5filternessus_scanning", title: "f5filternessus_scanning" });
    const r = parsePipelineOverview(JSON.stringify([{ rootid: F5, status: 0, body: "x" }]));
    expect(r.problems.join(" ")).toMatch(/no filetype/);
    expect(parsePipelineOverview('[{"id": "a"}]').problems[0]).toMatch(/rootid or rootname/);
  });

  it("warns when PowerShell cut the module properties short", () => {
    const cut = JSON.stringify([{ rootname: "p", rootid: "p1", status: 0, filetype: "application/vnd.splunk.search-module-properties",
      body: { configuration: "@{preview=; production=}", runtimeProfile: "ingestProcessor" } }]);
    expect(parsePipelineOverview(cut).problems.join(" ")).toMatch(/every level deep/);
  });

  it("links the hosts, sourcetypes and indexes its rules match", () => {
    const pipe = { id: "acme:dmPipeline:p", type: "dmPipeline", name: "p", instance: "acme", product: "splunk", properties: {} } as Entity;
    const mk = (type: string, name: string, instance = "acme") => ({ id: `${instance}:${type}:${name}`, type, name, instance, product: "splunk" }) as Entity;
    const others = [mk("host", "web01"), mk("host", "db01"), mk("index", "netfw"), mk("index", "main"), mk("sourcetype", "f5:irule"), mk("index", "netfw", "other")];
    const start = { schemaVersion: "0.2", generatedAt: "2026-12-08T00:00:00Z", instances: [{ id: "acme", name: "Acme", kind: "splunkCloud" }, { id: "other", name: "Other", kind: "splunkCloud" }],
      entities: [pipe, ...others], edges: [] } as never as CatalogBundle;
    const detail = JSON.stringify([{ rootname: "p", rootid: "p1", status: 0, filetype: "application/vnd.splunk.search-module-properties", body: { configuration: { production: { source: [
      { field: "host", operator: "EQUALS", values: ["web*"] },
      { field: "index", operator: "IN", values: ["netfw", "missing"] },
      { field: "sourcetype", operator: "MATCH", values: ["/^f5:/"] },
      { field: "source", operator: "MATCH", values: ["/syslog/"] },
    ] } } } }]);
    const list = parsePipelineOverview(detail).pipelines.map((p) => ({ ...p, by: "admin", at: "2026-12-08T00:00:00Z" }));
    expect(list[0].detail?.source?.map((r) => r.field)).toEqual(["host", "index", "sourcetype", "source"]);
    const b = withIngestPipelines(start, list);
    expect(new Catalog(b).edgesFrom(pipe.id).map((x) => [x.to, x.type])).toEqual([
      ["acme:host:web01", "reads"], ["acme:index:netfw", "reads"], ["acme:sourcetype:f5:irule", "reads"],
    ]);
    expect(new Catalog(withIngestPipelines(b, [])).edgesFrom(pipe.id)).toHaveLength(0);
  });

  it("reads the SPL2, source, destination, parameters, preview and file statuses", () => {
    const r = parsePipelineOverview(DETAIL);
    expect(r.pipelines).toHaveLength(1);
    const [p] = r.pipelines;
    expect(p).toMatchObject({ _key: `ippipe-${F5}`, pipelineId: F5, title: "f5filternessus_scanning", runtime: "INGEST", detailOnly: true });
    expect(p.detail).toEqual({
      spl2: "/* filter f5, ask <user> */\n$pipeline = | from $source | where match(_raw, /^(<\\d+>|\\w{3}\\s+\\d{1,2})/)\n| into $destination;",
      source: [{ field: "sourcetype", operator: "MATCH", values: ["/^f5:.+:(irule|syslog)$/"] }],
      destination: { name: "splunk_indexer", namespace: "splunk.gdi.cp" },
      parameters: { destination: "log_sink", metrics_destination: "metric_sink", source: "log_source" },
      runtimeProfile: "ingestProcessor",
      version: "9.3",
      preview: { source: "/shared.pipelines/f5_irules_", kind: "Sampledata", partition: "match(sourcetype, /^f5:.+:irule$/)", maxEvents: 1000, earliest: "-30m@m", latest: "now" },
      files: [
        { file: "pipeline", status: 428, message: "precondition-required: file has not been uploaded yet" },
        { file: "SPL2 module", status: 0 },
        { file: "module properties", status: 0 },
      ],
    });
    expect(r.problems).toEqual(["f5filternessus_scanning: the pipeline file could not be read (428, precondition-required: file has not been uploaded yet)."]);
    expect(JSON.stringify(r)).not.toMatch(/example\.com|abc/);
  });

  it("does not keep SPL2 with a secret", () => {
    const r = parsePipelineOverview(JSON.stringify([{ rootname: "x", rootid: "x1", status: 0, filetype: "application/vnd.splunk.search-module", body: '| eval password="hunter2"' }]));
    expect(r.pipelines[0].detail?.spl2).toBeUndefined();
    expect(r.problems[0]).toMatch(/SPL2 holds a key, secret or password/);
  });

  it("keeps the overview and the details together, imported in either order", () => {
    const at = { by: "admin", at: "2026-12-08T00:00:00Z" };
    const overview = saved(OVERVIEW);
    const detail = parsePipelineOverview(DETAIL).pipelines;
    const a = mergeImported(detail, overview).find((p) => p.pipelineId === F5)!;
    expect(a).toMatchObject({ title: "f5:filter:nessus_scanning", publishedAt: "2026-06-15T00:54:00Z", detail: { version: "9.3" } });
    expect(a).not.toHaveProperty("detailOnly");
    const b = mergeImported(parsePipelineOverview(OVERVIEW).pipelines, detail.map((p) => ({ ...p, ...at }))).find((p) => p.pipelineId === F5)!;
    expect(b).toMatchObject({ title: "f5:filter:nessus_scanning", detail: { version: "9.3" } });
    expect(b).not.toHaveProperty("detailOnly");
  });

  it("tests source values", () => {
    expect(sourceTest("MATCH", "/^f5:.+:(irule|syslog)$/")!("f5:bigip:irule")).toBe(true);
    expect(sourceTest("MATCH", "/^f5:.+:(irule|syslog)$/")!("f5:bigip:asm")).toBe(false);
    expect(sourceTest("MATCH", "/F5/i")!("f5")).toBe(true);
    expect(sourceTest("EQUALS", "F5:x")!("f5:x")).toBe(true);
    expect(sourceTest("MATCH", "/(/")).toBeUndefined();
    expect(sourceTest("NOT", "x")).toBeUndefined();
    expect(sourceTest("EQUALS", "f5:*")!("F5:bigip")).toBe(true);
    expect(sourceTest("EQUALS", "f5:*")!("xf5:bigip")).toBe(false);
    expect(sourceTest("LIKE", "web%.example")!("web01.example")).toBe(true);
    expect(sourceTest("EQUALS", "a.b")!("axb")).toBe(false);
  });

  it("adds the details to the catalog's pipeline, links what it reads and sends to, and takes them off again", () => {
    const pipe = { id: "acme:dmPipeline:f5filternessus_scanning", type: "dmPipeline", name: "f5filternessus_scanning", instance: "acme", product: "splunk", properties: { status: "APPLIED" } } as Entity;
    const sts = ["f5:bigip:irule", "f5:bigip:syslog", "f5:bigip:asm", "cisco:asa"].map((n) => ({ id: `acme:sourcetype:${n}`, type: "sourcetype", name: n, instance: "acme", product: "splunk" }) as Entity);
    const dest = { id: "acme:dmDestination:splunk_indexer", type: "dmDestination", name: "splunk_indexer", instance: "acme", product: "splunk" } as Entity;
    const start = { schemaVersion: "0.2", generatedAt: "2026-12-08T00:00:00Z", instances: [{ id: "acme", name: "Acme", kind: "splunkCloud" }],
      entities: [pipe, ...sts, dest], edges: [{ from: pipe.id, to: "acme:sourcetype:f5:bigip:irule", type: "reads" }] } as never as CatalogBundle;
    const list = parsePipelineOverview(DETAIL).pipelines.map((p) => ({ ...p, by: "admin", at: "2026-12-08T00:00:00Z" }));
    const b = withIngestPipelines(start, list);
    const e = b.entities.find((x) => x.id === pipe.id)!;
    expect(e.properties).toMatchObject({ status: "APPLIED", pipelineId: F5, runtime: "INGEST", pipelineDetail: { version: "9.3", linked: [{ to: dest.id, type: "feeds" }] } });
    // Nothing said about publishing: only the details were imported.
    expect(e.properties).not.toHaveProperty("published");
    expect(list[0].detail).not.toHaveProperty("linked");
    const c = new Catalog(b);
    // Its partition (match(sourcetype, /^f5:.+:irule$/)) reads the irule sourcetype only, not syslog as its source rules do.
    expect(c.edgesFrom(pipe.id).map((x) => [x.to, x.type]).sort()).toEqual([
      [dest.id, "feeds"], ["acme:sourcetype:f5:bigip:irule", "reads"],
    ]);
    const again = withIngestPipelines(b, list);
    expect(new Catalog(again).edgesFrom(pipe.id)).toHaveLength(2);
    const none = withIngestPipelines(b, []);
    expect(new Catalog(none).edgesFrom(pipe.id).map((x) => x.to)).toEqual(["acme:sourcetype:f5:bigip:irule"]);
    expect(none.entities.find((x) => x.id === pipe.id)!.properties).not.toHaveProperty("pipelineDetail");
  });

  it("reads what its preview partition matches, else what its source rules match", () => {
    const pipe = { id: "acme:dmPipeline:f5filternessus_scanning", type: "dmPipeline", name: "f5filternessus_scanning", instance: "acme", product: "splunk", properties: {} } as Entity;
    const ent = (type: string, n: string) => ({ id: `acme:${type}:${n}`, type, name: n, instance: "acme", product: "splunk" }) as Entity;
    const objs = [
      ...["f5:bigip:irule", "f5:bigip:syslog", "cisco:asa"].map((n) => ent("sourcetype", n)),
      ...["netfw", "main"].map((n) => ent("index", n)), ...["lb01", "lb02", "fw01"].map((n) => ent("host", n)),
    ];
    const feeds = (a: string, b: string) => ({ from: a, to: b, type: "feeds" });
    const start = { schemaVersion: "0.2", generatedAt: "2026-12-08T00:00:00Z", instances: [{ id: "acme", name: "Acme", kind: "splunkCloud" }],
      entities: [pipe, ...objs], edges: [
        feeds("acme:host:lb01", "acme:sourcetype:f5:bigip:irule"), feeds("acme:host:lb02", "acme:sourcetype:f5:bigip:syslog"),
        feeds("acme:host:fw01", "acme:sourcetype:cisco:asa"),
        feeds("acme:sourcetype:f5:bigip:irule", "acme:index:netfw"), feeds("acme:sourcetype:f5:bigip:syslog", "acme:index:main"),
        feeds("acme:sourcetype:cisco:asa", "acme:index:netfw"),
      ] } as never as CatalogBundle;
    const [p] = parsePipelineOverview(DETAIL).pipelines;
    const base = { ...p, by: "admin", at: "2026-12-08T00:00:00Z" };
    const reads = (partition: string | undefined, source = p.detail!.source) => new Catalog(withIngestPipelines(start,
      [{ ...base, detail: { ...p.detail!, source, preview: { ...p.detail!.preview, partition } } }]))
      .edgesFrom(pipe.id).filter((x) => x.type === "reads").map((x) => x.to).sort();
    expect(reads("match(sourcetype, /^f5:.+:irule$/)")).toEqual(["acme:sourcetype:f5:bigip:irule"]);
    // Several fields: what is in a combination on which the whole partition holds.
    expect(reads('match(sourcetype, /^f5:/) AND index == "netfw"')).toEqual(["acme:index:netfw", "acme:sourcetype:f5:bigip:irule"]);
    expect(reads('index == "netfw" AND NOT match(host, /^lb/)')).toEqual(["acme:host:fw01", "acme:index:netfw"]);
    // No partition, or one not read: its source rules (sourcetype MATCH /^f5:.+:(irule|syslog)$/).
    expect(reads(undefined)).toEqual(["acme:sourcetype:f5:bigip:irule", "acme:sourcetype:f5:bigip:syslog"]);
    expect(reads("match(sourcetype,")).toEqual(["acme:sourcetype:f5:bigip:irule", "acme:sourcetype:f5:bigip:syslog"]);
    expect(reads(undefined, [])).toEqual([]);
  });
});

describe("next to a published catalog", () => {
  it("reads ingest-pipelines.json beside catalog.json, and nothing when there is none", async () => {
    const asked: string[] = [];
    const ok = async (url: string) => { asked.push(url); return new Response(DETAIL); };
    const got = await fetchStaticPipelines("https://example.test/demo/catalog/catalog.json", "2026-12-08T00:00:00Z", ok);
    expect(asked).toEqual(["https://example.test/demo/catalog/ingest-pipelines.json"]);
    expect(got.map((p) => [p.pipelineId, p.at, p.detail?.version])).toEqual([[F5, "2026-12-08T00:00:00Z", "9.3"]]);
    expect(await fetchStaticPipelines("https://x.test/c/catalog.json", "", async () => new Response("", { status: 404 }))).toEqual([]);
    expect(await fetchStaticPipelines("https://x.test/c/catalog.json", "", async () => new Response("<!doctype html>"))).toEqual([]);
    expect(await fetchStaticPipelines("https://x.test/c/catalog.json", "", async () => { throw new Error("offline"); })).toEqual([]);
  });
});

describe("ip_pipelines label", () => {
  it("is its own plural", async () => {
    const { pluralTypeLabel } = await import("./labels");
    expect(pluralTypeLabel("ipPipelines")).toBe("ip_pipelines");
    expect(pluralTypeLabel("dbServer")).toBe("DB Servers");
  });
});
