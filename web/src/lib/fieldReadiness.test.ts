import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { fieldReadiness } from "./fieldReadiness";
import { FieldReadiness } from "../components/FieldReadiness";

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").slice(2).join(":"), product: "splunk", instance: "i", ...extra,
});
const field = (st: string, name: string, sampledIt = true) =>
  e(`i:field:${st}/${name}`, "field", { properties: { sourcetype: st, field: name, ...(sampledIt ? { observed: { coverage: 1 } } : { definedIn: "configuration" }) } });
const det = e("i:correlationSearch:es/Logons", "correlationSearch", {
  properties: { mitreAttack: ["T1078"] },
  lineage: { fields: { source: "events", used: [
    { name: "EventCode", how: ["filter"] }, { name: "user", how: ["groupBy"] }, { name: "src_ip", how: ["output"] }, { name: "host", how: ["groupBy"] },
  ] } } as Entity["lineage"],
});
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities: [
    e("i:index:auth", "index"),
    e("i:sourcetype:win", "sourcetype"), e("i:sourcetype:linux", "sourcetype"), e("i:sourcetype:new", "sourcetype"),
    field("win", "EventCode"), field("win", "user"),
    field("linux", "user"), field("linux", "pid"),
    // Defined in props.conf only: nothing sampled, so its gaps are unknown.
    field("new", "user", false),
    det,
  ],
  edges: [
    { from: "i:sourcetype:win", to: "i:index:auth", type: "feeds" },
    { from: "i:sourcetype:linux", to: "i:index:auth", type: "feeds" },
    { from: "i:sourcetype:new", to: "i:index:auth", type: "feeds" },
    { from: det.id, to: "i:index:auth", type: "reads" },
    ...["win/EventCode", "win/user", "linux/user", "linux/pid", "new/user"].map((f) => ({ from: `i:sourcetype:${f.split("/")[0]}`, to: `i:field:${f}`, type: "contains" as const })),
  ],
};
const c = new Catalog(bundle);

describe("field readiness of a detection", () => {
  it("says per feeding sourcetype whether each field is provided, lacking or unknown", () => {
    const r = fieldReadiness(c, c.byId.get(det.id)!)!;
    expect(r.sourcetypes.map((s) => s.name)).toEqual(["linux", "new", "win"]);
    // host is on every event: not listed.
    const by = Object.fromEntries(r.fields.map((f) => [f.name, Object.fromEntries(f.bySourcetype.map((b) => [b.sourcetype.name, b.state]))]));
    expect(by).toEqual({
      EventCode: { linux: "lacking", new: "unknown", win: "provided" },
      user: { linux: "provided", new: "provided", win: "provided" },
      src_ip: { linux: "lacking", new: "unknown", win: "lacking" },
    });
    expect(r.lacking).toBe(2);
  });

  it("names the sourcetype directly read, when the search names one", () => {
    const narrowed = new Catalog({ ...bundle, edges: [...bundle.edges, { from: det.id, to: "i:sourcetype:win", type: "reads" }] });
    expect(fieldReadiness(narrowed, narrowed.byId.get(det.id)!)!.sourcetypes.map((s) => s.name)).toEqual(["win"]);
  });

  it("checks a data model detection's bare field names against the model's feeders, on the demo", () => {
    const demo = new Catalog(demoBundle());
    const dm = demo.entities.find((x) => x.type === "correlationSearch" && x.instance === "acme" && (x.lineage?.fields as { source?: string } | undefined)?.source === "datamodel")!;
    const r = fieldReadiness(demo, dm);
    expect(r).toBeDefined();
    for (const f of r!.fields) expect(f.field.includes(".")).toBe(false);
    const ev = demo.byId.get("acme:correlationSearch:DA-ESS-ContentUpdate/ESCU - Admin Logon Outside Hours")!;
    const r2 = fieldReadiness(demo, ev)!;
    expect(r2.sourcetypes.length).toBeGreaterThan(0);
    expect(r2.fields.map((f) => f.name)).toContain("EventCode");
  });

  it("shows Fields it needs on the detection panel", () => {
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(FieldReadiness, { catalog: c, entity: c.byId.get(det.id)! })));
    expect(html).toContain("<h3>Fields it needs</h3>");
    expect(html).toContain("2 missing where fields were sampled");
    expect(html).toContain("Download CSV");
    expect(renderToStaticMarkup(createElement(MemoryRouter, null, createElement(FieldReadiness, { catalog: c, entity: c.byId.get("i:index:auth")! })))).toBe("");
  });
});
