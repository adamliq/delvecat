import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { coverage, type AttackData } from "./coverage";
import { detectionRows, LAYER_COLOURS, navigatorLayer } from "./attackExport";
import { toCsv } from "./health";

const attack: AttackData = {
  version: "16.1",
  attribution: "test",
  tactics: [{ id: "TA0006", shortname: "credential-access", name: "Credential Access" }],
  techniques: [
    { id: "T1110", name: "Brute Force", tactics: ["credential-access"] },
    { id: "T1110.001", name: "Password Guessing", tactics: ["credential-access"], parent: "T1110" },
    { id: "T1003", name: "OS Credential Dumping", tactics: ["credential-access"] },
  ],
};
const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split("/").pop()!, product: "splunk", instance: "i", ...extra,
});
const det = (name: string, mitre: string[], extra: Partial<Entity> = {}) =>
  e(`i:correlationSearch:es/${name}`, "correlationSearch", { properties: { mitreAttack: mitre }, ...extra });
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities: [
    e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
    det("brute", ["T1110.001"]),
    det("=dump", ["T1003", "T9999"], { disabled: true }),
  ],
  edges: [{ from: "i:correlationSearch:es/brute", to: "i:index:auth", type: "reads" }],
};
const c = new Catalog(bundle);
const cov = coverage(c, attack);

describe("ATT&CK exports", () => {
  it("makes a Navigator layer of the techniques as mapped, scored by detections that can fire", () => {
    const layer = navigatorLayer(cov, attack, "Delvecat coverage");
    expect(layer.domain).toBe("enterprise-attack");
    expect(layer.versions).toEqual({ attack: "16", navigator: "5.1.0", layer: "4.5" });
    const by = Object.fromEntries(layer.techniques.map((t) => [t.techniqueID, t]));
    // A sub-technique stays one; a technique not in this ATT&CK version is left out.
    expect(Object.keys(by).sort()).toEqual(["T1003", "T1110.001"]);
    expect(by["T1110.001"].score).toBe(1);
    expect(by["T1110.001"].color).toBe(LAYER_COLOURS.covered);
    expect(by.T1003.score).toBe(0);
    expect(by.T1003.color).toBe(LAYER_COLOURS.weak);
    expect(by.T1003.comment).toContain("=dump (Disabled)");
    expect(JSON.parse(JSON.stringify(layer))).toEqual(layer);
  });

  it("lists every detection in the CSV, with its blockers, and keeps formulas inert", () => {
    const rows = detectionRows(cov.detections, (id) => (id === "i" ? "Prod" : id));
    expect(rows[0]).toEqual(["Detection", "Stack", "App", "State", "Blockers", "Techniques", "Data models", "Last fired", "Times fired", "Risk events"]);
    expect(rows).toHaveLength(3);
    const dump = rows.find((r) => r[0] === "=dump")!;
    expect(dump[1]).toBe("Prod");
    expect(dump[3]).toBe("Disabled");
    expect(String(dump[4])).toContain("Disabled");
    expect(toCsv(rows)).toContain(`"'=dump"`);
  });
});
