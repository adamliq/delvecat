import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { fieldsOfTerm, glossaryRows, sourcetypeNamed, termsOfField, termUsage } from "./glossaryFields";
import { kpis } from "./insights";
import { problems } from "./risk";
import { cimCoverage, compareSchemas, dataModelFields, dataModelsOf, fieldType, nullRate, similarSchemas } from "./schema";

const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
  ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra });
const E = (a: Entity, type: Edge["type"], b: Entity): Edge => ({ from: a.id, to: b.id, type });
const fld = (st: string, n: string, numeric: boolean | undefined, coverage?: number) =>
  ent("field", `${st}/${n}`, { displayName: n, properties: { sourcetype: st, field: n, ...(numeric === undefined ? {} : { numeric }), ...(coverage === undefined ? {} : { observed: { coverage, distinctCount: 3 } }) } });

const fw = ent("sourcetype", "fw");
const web = ent("sourcetype", "web");
const fwF = [fld("fw", "src_ip", false, 1), fld("fw", "dest_port", true, 1), fld("fw", "action", false, 0.8), fld("fw", "vendor", undefined)];
const webF = [fld("web", "src_ip", false, 1), fld("web", "dest_port", false, 1), fld("web", "status", true, 1)];
const tag = ent("tag", "network");
const dm = ent("dataModel", "Network_Traffic", { properties: { datasets: [{ name: "All_Traffic", fields: ["_time", "host", "All_Traffic"] }] } });
const dmOwn = ent("dataModel", "Own", { properties: { datasets: [{ name: "Root", fields: ["Root.status", "Root.uri", "Root.method"] }] } });

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities: [fw, web, ...fwF, ...webF, tag, dm, dmOwn],
  edges: [...fwF.map((f) => E(fw, "contains", f)), ...webF.map((f) => E(web, "contains", f)), E(tag, "mapsTo", fw), E(dm, "uses", tag), E(dmOwn, "reads", web)],
  glossary: [{ term: "Source address", fields: ["src_ip"] }],
};
const c = new Catalog(bundle);

describe("schemas", () => {
  it("types fields and measures null rates", () => {
    expect(fwF.map(fieldType)).toEqual(["string", "number", "string", "unknown"]);
    expect(nullRate(fwF[2])).toBeCloseTo(0.2);
    expect(nullRate(fwF[3])).toBeUndefined();
  });

  it("finds data models through tags or direct reads, falling back to the CIM reference", () => {
    expect(dataModelsOf(c, fw).map((m) => m.name)).toEqual(["Network_Traffic"]);
    expect(dataModelsOf(c, web).map((m) => m.name)).toEqual(["Own"]);
    expect(dataModelFields(dm).fromReference).toBe(true);
    expect(dataModelFields(dmOwn)).toEqual({ names: new Set(["status", "uri", "method"]), fromReference: false });
    const cov = cimCoverage(c, fw);
    expect([...cov.cimFields].sort()).toEqual(["action", "dest_port", "src_ip"]);
    expect(cov.pct).toBe(75);
  });

  it("compares and ranks similar schemas", () => {
    const rows = compareSchemas(c, fw, web);
    expect(rows.map((r) => [r.name, r.status])).toEqual([
      ["action", "onlyA"], ["dest_port", "differs"], ["src_ip", "same"], ["status", "onlyB"], ["vendor", "onlyA"],
    ]);
    const sim = similarSchemas(c, fw);
    expect(sim.map((s) => [s.entity.name, s.shared, Math.round(s.score * 100)])).toEqual([["web", ["dest_port", "src_ip"], 40]]);
  });

  it("lists a schema on several stacks once, preferring the object's own stack", () => {
    // web on stack j shares more with fw than web on fw's own stack i; dns is on j and k only.
    const on = (inst: string, type: EntityType, name: string) => ent(type, name, { id: `${inst}:${type}:${name}`, instance: inst });
    const webJ = on("j", "sourcetype", "web"), dnsJ = on("j", "sourcetype", "dns"), dnsK = on("k", "sourcetype", "dns");
    const fJ = (st: Entity, n: string) => on(st.instance!, "field", `${st.name}/${n}`);
    const webJF = ["src_ip", "dest_port", "action"].map((n) => fJ(webJ, n));
    const dnsJF = [fJ(dnsJ, "src_ip")], dnsKF = [fJ(dnsK, "src_ip"), fJ(dnsK, "dest_port")];
    const multi = new Catalog({
      ...bundle,
      instances: [...bundle.instances, { id: "j", name: "j", kind: "splunkEnterprise" }, { id: "k", name: "k", kind: "splunkEnterprise" }],
      entities: [...bundle.entities, webJ, dnsJ, dnsK, ...webJF, ...dnsJF, ...dnsKF],
      edges: [...bundle.edges, ...webJF.map((f) => E(webJ, "contains", f)), ...dnsJF.map((f) => E(dnsJ, "contains", f)), ...dnsKF.map((f) => E(dnsK, "contains", f))],
    });
    const sim = similarSchemas(multi, fw);
    // web on i (40%) is kept over web on j (75%), and so comes after dns on k (50%): best first.
    expect(sim.map((s) => [s.entity.id, Math.round(s.score * 100)])).toEqual([["k:sourcetype:dns", 50], ["i:sourcetype:web", 40]]);
  });

  it("links glossary terms to fields by name", () => {
    expect(termsOfField(c, fwF[0])).toEqual(["Source address"]);
    expect(fieldsOfTerm(c, bundle.glossary![0]).map((f) => f.name).sort()).toEqual(["fw/src_ip", "web/src_ip"]);
  });

  it("lists glossary terms with their objects, fields and sourcetypes", () => {
    const withUse = new Catalog({
      ...bundle,
      entities: [...bundle.entities, ent("savedSearch", "s", { annotations: { glossaryTerms: ["source ADDRESS"] } })],
      glossary: [{ term: "Source address", fields: ["src_ip"] }, { term: "Unused" }],
    });
    const rows = glossaryRows(withUse);
    expect(rows.map((r) => [r.t.term, r.objects, r.tf.fields.map((f) => f.name), [...r.tf.sourcetypes]])).toEqual([
      ["Source address", 1, ["fw/src_ip", "web/src_ip"], ["fw", "web"]],
      ["Unused", 0, [], []],
    ]);
    expect(termUsage(withUse).get("source address")!.map((e) => e.name)).toEqual(["s"]);
    expect(sourcetypeNamed(withUse, "web")).toBe(web);
    expect(sourcetypeNamed(withUse, "nope")).toBeUndefined();
  });

  it("works the glossary out once per catalog, quickly however large", () => {
    const sts = Array.from({ length: 1500 }, (_, i) => ent("sourcetype", `st${i}`));
    const names = ["user", "src_ip", "dest_ip", "action", "app", "status"];
    const fields = sts.flatMap((s) => names.map((n) => fld(s.name, n, false, 1)));
    const filler = Array.from({ length: 150_000 }, (_, i) => ent("savedSearch", `s${i}`, i % 1000 ? {} : { annotations: { glossaryTerms: ["User"] } }));
    const big = new Catalog({ ...bundle, entities: [...filler, ...sts, ...fields], edges: [], glossary: names.map((n) => ({ term: n === "user" ? "User" : n, fields: [n] })) });
    const t = performance.now();
    const rows = glossaryRows(big);
    let linked = 0;
    for (const r of rows) for (const st of r.tf.sourcetypes) if (sourcetypeNamed(big, st)?.name === st) linked++;
    expect(performance.now() - t).toBeLessThan(2000); // the page took 15 s a render at 300,000 objects
    expect(linked).toBe(1500 * names.length);
    expect(glossaryRows(big)).toBe(rows); // typing in the filter box does not work it out again
    expect(rows.find((r) => r.t.term === "User")).toMatchObject({ objects: 150 });
    expect(rows[0].tf.fields).toHaveLength(1500);
  });

  it("counts failing quality checks as a risk, but not health ones twice", () => {
    const st = ent("sourcetype", "q", { quality: { passed: 0, failed: 2, tests: [
      { test: "fresh", expectation: "", result: "No new events", status: "fail", source: "default" },
      { test: "notNull", field: "src_ip", expectation: "", result: "80% filled", status: "fail", source: "default" },
    ] } });
    expect(problems(st).map((p) => [p.kind, p.summary])).toEqual([["quality", "data quality: src_ip 80% filled"]]);
  });

  it("computes KPIs against targets", () => {
    const k = Object.fromEntries(kpis(c, true, { fieldsInCim: [3, 4], fieldsWithTerm: [2, 7] }).map((x) => [x.key, x]));
    expect(k.cim.value).toBe(75);
    expect(k.terms.value).toBe(29);
    expect(k.quality.value).toBeUndefined();
  });
});
