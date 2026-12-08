import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { EntitySearch, FACETS } from "./search";
import {
  changedSincePublished, parsePipelineOverview, PIPELINE_OVERVIEW, pipelineSignature, pipelineStore, runtimeOf, withIngestPipelines,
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
      "Item 2 (x) has no title or name.",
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
