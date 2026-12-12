import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { FACETS } from "./search";
import { searchRoles, summaryWriters, writtenBy } from "./searchRoles";

const search = (name: string, app: string, properties: Record<string, unknown>, commands: string[] = []) =>
  ({ id: `a:savedSearch:${app}/${name}`, type: "savedSearch", name, app, product: "splunk", instance: "a", properties, lineage: { commands } }) as unknown as Entity;

describe("search roles", () => {
  it("reads table datasets, key indicators and swim lanes from settings", () => {
    expect(searchRoles(search("d", "web", { dataset: { type: "table" } }))).toEqual(["tableDataset"]);
    expect(searchRoles(search("k", "SplunkEnterpriseSecuritySuite", { keyIndicator: { title: "T" } }))).toEqual(["keyIndicator"]);
    expect(searchRoles(search("s", "SplunkEnterpriseSecuritySuite", { swimLanes: [{ investigator: "asset" }] }))).toEqual(["swimLane"]);
    expect(searchRoles(search("plain", "web", { search: "index=web" }))).toEqual([]);
  });

  it("calls a lookup-writing search in an ES app a search-driven lookup", () => {
    expect(searchRoles(search("g", "DA-ESS-ThreatIntelligence", {}, ["tstats", "outputlookup"]))).toEqual(["searchDrivenLookup"]);
    expect(searchRoles(search("g", "acme_ops", {}, ["outputlookup"]))).toEqual(["lookupGenerating"]);
    expect(searchRoles(search("g", "acme_ops", { actions: ["lookup"] }))).toEqual(["lookupGenerating"]);
  });

  it("finds summary indexing by action or command, and names it in the filter", () => {
    expect(searchRoles(search("s", "web", { actions: ["summary_index"] }))).toEqual(["summaryIndexing"]);
    expect(searchRoles(search("s", "web", {}, ["stats", "collect"]))).toEqual(["summaryIndexing"]);
    expect(FACETS.searchRole(search("s", "web", {}, ["sistats"]))).toEqual(["Summary indexing"]);
  });

  it("marks an index a summary index only when summary indexing fills it", () => {
    const rollup = search("Rollup", "web", {}, ["collect"]);
    const detection = { ...search("Det", "es", { actions: ["notable"] }), type: "correlationSearch", id: "a:correlationSearch:es/Det" } as Entity;
    const b = {
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }],
      entities: [
        rollup, detection,
        { id: "a:index:summary", type: "index", name: "summary", product: "splunk", instance: "a" },
        { id: "a:index:notable", type: "index", name: "notable", product: "splunk", instance: "a" },
      ],
      edges: [
        { from: rollup.id, to: "a:index:summary", type: "writes", origin: "spl" },
        { from: detection.id, to: "a:index:notable", type: "writes", origin: "config" },
      ],
    } as unknown as CatalogBundle;
    const c = new Catalog(b);
    expect(summaryWriters(c, c.byId.get("a:index:summary")!).map((e) => e.name)).toEqual(["Rollup"]);
    expect(summaryWriters(c, c.byId.get("a:index:notable")!)).toEqual([]);
    expect(writtenBy(c, rollup, "index").map((e) => e.name)).toEqual(["summary"]);
  });
});
