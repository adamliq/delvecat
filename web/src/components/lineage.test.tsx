import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Edge, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { traceLines } from "./lineageTrace";
import { SourcetypeFieldLineage } from "./SourcetypeFieldLineage";

describe("tracing a node of a lineage drawing", () => {
  // Two firewall fields feed their data model fields; one search reads both, another one.
  const line = (a: string, b: string) => ({ key: `${a}>${b}`, ends: [a, b] });
  const lines = [
    line("f:action", "d:action"), line("f:src", "d:src"), line("f:dest", "d:dest"),
    line("d:action", "c:both"), line("d:src", "c:both"), line("d:src", "c:src"), line("d:dest", "c:dest"),
  ];

  it("lights what a field feeds, not the other fields of a reader they share", () => {
    expect([...traceLines(lines, "f:action")].sort()).toEqual(["d:action>c:both", "f:action>d:action"]);
    expect([...traceLines(lines, "f:src")].sort()).toEqual(["d:src>c:both", "d:src>c:src", "f:src>d:src"]);
  });

  it("lights what feeds a reader, and both ways from the middle", () => {
    expect([...traceLines(lines, "c:both")].sort()).toEqual(["d:action>c:both", "d:src>c:both", "f:action>d:action", "f:src>d:src"]);
    expect([...traceLines(lines, "d:src")].sort()).toEqual(["d:src>c:both", "d:src>c:src", "f:src>d:src"]);
    expect(traceLines(lines, "nowhere").size).toBe(0);
  });
});

describe("field lineage of a sourcetype mapped to two data models", () => {
  const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
    ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra });
  const E = (a: Entity, type: Edge["type"], b: Entity): Edge => ({ from: a.id, to: b.id, type });
  const fld = (n: string) => ent("field", `fw/${n}`, { displayName: n, properties: { sourcetype: "fw", field: n } });
  const fw = ent("sourcetype", "fw");
  const fields = ["action", "bytes", "user"].map(fld);
  const model = (name: string, root: string, names: string[]) =>
    ent("dataModel", name, { properties: { datasets: [{ name: root, fields: names.map((n) => `${root}.${n}`) }] } });
  const traffic = model("Network_Traffic", "All_Traffic", ["action", "bytes", "src"]);
  const auth = model("Authentication", "Authentication", ["action", "user", "src"]);
  // A search over Authentication using bytes (not one of its fields) and user (one).
  const search = ent("savedSearch", "logins", {
    lineage: { fields: { source: "datamodel", used: [{ name: "Authentication.bytes", how: ["groupBy"] }, { name: "Authentication.user", how: ["groupBy"] }] } },
  });
  const bundle: CatalogBundle = {
    schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
    entities: [fw, ...fields, traffic, auth, search],
    edges: [...fields.map((f) => E(fw, "contains", f)), E(traffic, "reads", fw), E(auth, "reads", fw), E(search, "reads", auth)],
  };
  const html = renderToStaticMarkup(
    <MemoryRouter><SourcetypeFieldLineage catalog={new Catalog(bundle)} entity={fw} /></MemoryRouter>,
  );
  // The middle column: each data model's name, then its rows.
  const middle = html.slice(html.indexOf("col-subhead"), html.indexOf("lineage-node"));
  const rows = (name: string) => {
    const part = middle.split("col-subhead").find((p) => p.includes(`>${name}</a>`)) ?? "";
    return [...part.matchAll(/col-node-name">([^<]+)</g)].map((m) => m[1]);
  };

  it("lists under each data model only its own fields", () => {
    expect(rows("Authentication")).toEqual(["action", "user"]);
    expect(rows("Network_Traffic")).toEqual(["action", "bytes"]);
  });

  it("draws a search over a data model reading only that model's fields", () => {
    expect(html).toContain("Saved Search · 1 field<");
    expect(html).toContain("Read by (1)");
    // One line into the search: from Authentication's user, not from a bytes row.
    expect(html.match(/C615,[\d.]+ 615,57 670,57/g)).toHaveLength(1);
  });
});

describe("link sentences", () => {
  it("reads consumer-to-source links from the consumer, and keeps drill-downs apart", async () => {
    const { LinkKinds } = await import("./LineageGraph");
    const html = renderToStaticMarkup(
      <LinkKinds
        edges={[{ from: "idx", to: "search", type: "reads" }, { from: "in", to: "idx", type: "feeds" }, { from: "d1", to: "d2", type: "drillsInto" }]}
        name={(id) => id}
      />,
    );
    expect(html).toContain("<li>search reads idx</li>");
    expect(html).toContain("<li>in feeds idx</li>");
    expect(html).toContain("<li>d2 drills into d1</li>");
    expect(html).toContain("Navigation, dashed: drills into (1)");
    expect(html).not.toMatch(/Data flow:[^.]*drills/);
  });
});
