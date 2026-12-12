import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { CYPHER_EXAMPLES, runCypher } from "./cypher";
import { demoBundle } from "./demoCatalog.testutil";
import { dependents, reliers } from "./lineage";
import { isCodeNumber, numberWithUnit, propLabel } from "./propertyFormat";
import { FACETS } from "./search";
import {
  assetState, assetUsers, EVERY_LABEL_CAP, isSoarObject, labelSenders, playbookRuns, playbookStarters, playbookState,
  productOf, resolveSoarRef, soarDestination, soarFacets, soarRefTypes, STATELESS_TYPES,
} from "./soar";

const ent = (instance: string, type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
  ({ id: `${instance}:${type}:${name}`, type, name, product: type.startsWith("soar") ? "soar" : "enterpriseSecurity", instance, ...extra });
const E = (a: Entity, type: Edge["type"], b: Entity): Edge => ({ from: a.id, to: b.id, type });

const app = ent("soar", "soarApp", "Palo Alto");
const unusedApp = ent("soar", "soarApp", "Old app", { product: "enterpriseSecurity" });
const asset = ent("soar", "soarAsset", "fw", { properties: { app: "Palo Alto", polls: true, pollLabel: "events", pollIntervalMinutes: 5, observed: { connectivity: "failed", connectivityCheckedAt: "2026-12-01T00:00:00Z" } } });
const spare = ent("soar", "soarAsset", "spare");
const pb = ent("soar", "soarPlaybook", "block", {
  displayName: "local/block", disabled: false,
  properties: { repository: "local", labels: ["malware", "gone"], assets: ["fw", "missing"], playbookType: "automation", active: true },
  usage: { playbookRuns: 40, playbookRunsFailed: 3, lastRun: "2026-12-01T00:00:00Z", runWindow: "-30d" } as Entity["usage"],
});
const sub = ent("soar", "soarPlaybook", "lookup", { properties: { repository: "community", playbookType: "input", active: false } });
const every = ent("soar", "soarPlaybook", "audit", { properties: { labels: ["*"], playbookType: "automation" } });
const label = ent("soar", "soarLabel", "malware", { usage: { containers30d: 12 } as Entity["usage"] });
const events = ent("soar", "soarLabel", "events");
const otherLabel = ent("soar2", "soarLabel", "malware");
const prod = ent("acme", "correlationSearch", "Malware found", { properties: { soarServer: "soar01", soarInstance: "soar" } });
const stg = ent("acme-stg", "correlationSearch", "Malware found", { properties: { soarServer: "soar02", soarInstance: "soar2" } });
const anywhere = ent("acme", "correlationSearch", "Unknown destination");
const rule = ent("soar", "esAutomationRule", "auto", { properties: { playbooks: ["local/block", "community/lookup", "nope"], detections: 1 } });

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-12-02T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "soar", name: "SOAR", kind: "soar" }, { id: "soar2", name: "SOAR 2", kind: "soar" }, { id: "acme", name: "acme", kind: "splunkEnterprise" }, { id: "acme-stg", name: "acme-stg", kind: "splunkEnterprise" }],
  entities: [app, unusedApp, asset, spare, pb, sub, every, label, events, otherLabel, prod, stg, anywhere, rule],
  edges: [
    E(asset, "uses", app), E(pb, "uses", asset), E(pb, "uses", app), E(pb, "uses", sub), E(rule, "uses", pb),
    E(label, "triggers", pb), E(prod, "triggers", label), E(stg, "triggers", otherLabel), E(anywhere, "triggers", label),
    E(asset, "feeds", events),
  ],
};
const c = new Catalog(bundle);

describe("SOAR references in properties", () => {
  it("names the types a property refers to", () => {
    expect(soarRefTypes("soarPlaybook", "labels")).toEqual(["soarLabel"]);
    expect(soarRefTypes("soarAsset", "app")).toEqual(["soarApp"]);
    expect(soarRefTypes("index", "app")).toBeUndefined();
  });

  it("resolves by id, repository/name and bare name on the same instance", () => {
    expect(resolveSoarRef(c, rule, ["soarPlaybook"], "local/block")?.id).toBe(pb.id);
    expect(resolveSoarRef(c, rule, ["soarPlaybook"], "community/lookup")?.id).toBe(sub.id);
    expect(resolveSoarRef(c, rule, ["soarPlaybook"], "other/block")).toBeUndefined();
    expect(resolveSoarRef(c, pb, ["soarAsset"], "fw")?.id).toBe(asset.id);
    expect(resolveSoarRef(c, pb, ["soarAsset"], asset.id)?.id).toBe(asset.id);
    expect(resolveSoarRef(c, pb, ["soarAsset"], "missing")).toBeUndefined();
    // A detection's labels are on the SOAR it sends to.
    expect(resolveSoarRef(c, prod, ["soarLabel"], "malware")?.id).toBe(label.id);
    expect(resolveSoarRef(c, stg, ["soarLabel"], "malware")?.id).toBe(otherLabel.id);
  });
});

describe("what starts a playbook", () => {
  it("lists the detections sending to its labels on its SOAR, and what runs it", () => {
    const s = playbookStarters(c, pb);
    expect(s.title).toBe("Triggered by");
    // stg sends to another SOAR's malware label.
    expect(s.items.map((e) => e.id).sort()).toEqual([prod.id, rule.id, anywhere.id].sort());
  });

  it("an input playbook is called by the playbooks that use it", () => {
    const s = playbookStarters(c, sub);
    expect(s.title).toBe("Called by");
    expect(s.items.map((e) => e.id)).toEqual([pb.id]);
  });

  it("a playbook on every label: the detections sending to any label (on its SOAR), capped", () => {
    const s = playbookStarters(c, every);
    expect(s.everyLabel).toBe(true);
    expect(s.items.map((e) => e.id).sort()).toEqual([prod.id, anywhere.id].sort());
    expect(EVERY_LABEL_CAP).toBeGreaterThan(10);
  });
});

describe("labels and assets", () => {
  it("what sends to a label, and the assets polling into it", () => {
    expect(labelSenders(c, label)).toEqual({ senders: [prod, anywhere].sort((a, b) => a.name.localeCompare(b.name)), assets: [], containers30d: 12 });
    expect(labelSenders(c, events).assets.map((a) => a.id)).toEqual([asset.id]);
  });

  it("the playbooks and rules using an asset", () => {
    expect(assetUsers(c, asset).map((e) => e.id)).toEqual([pb.id]);
    expect(assetState(asset)).toEqual({ connectivity: "failed", checkedAt: "2026-12-01T00:00:00Z", polls: true, pollLabel: "events", pollMinutes: 5 });
    expect(assetState(spare)).toBeUndefined();
  });

  it("runs, state and wording", () => {
    expect(playbookRuns(pb)).toEqual({ runs: 40, failed: 3, failedPct: 7.5, lastRun: "2026-12-01T00:00:00Z", window: "-30d" });
    expect(playbookRuns(sub)).toBeUndefined();
    expect(playbookState(pb)).toBe("Active");
    expect(playbookState(sub)).toBe("Inactive");
    expect(playbookState(every)).toBeUndefined();
    expect(STATELESS_TYPES.has("soarLabel")).toBe(true);
    expect(isSoarObject(unusedApp)).toBe(true);
    expect(productOf(unusedApp)).toBe("soar");
    expect(isSoarObject(ent("acme", "adaptiveResponseAction", "sendtophantom", { product: "soar" }))).toBe(false);
    expect(soarDestination(prod)).toEqual({ server: "soar01", instance: "soar" });
    expect(soarDestination(anywhere)).toBeUndefined();
  });
});

describe("Browse filters", () => {
  const f = soarFacets(c, FACETS.usage);
  it("by label, asset, app and state", () => {
    expect(f.soarLabel(pb).sort()).toEqual(["gone", "malware"]);
    expect(f.soarLabel(every)).toEqual(["(every label)"]);
    expect(f.soarLabel(prod)).toEqual(["malware"]);
    expect(f.soarLabel(asset)).toEqual(["events"]);
    expect(f.soarAsset(pb).sort()).toEqual(["fw", "missing"]);
    expect(f.soarApp(asset)).toEqual(["Palo Alto"]);
    expect(f.soarApp(pb)).toEqual(["Palo Alto"]);
    expect(f.playbookState(sub)).toEqual(["Inactive"]);
    expect(f.playbookState(asset)).toEqual([]);
  });

  it("assets and apps nothing uses", () => {
    expect(f.usage(spare)).toEqual(["unused"]);
    expect(f.usage(unusedApp)).toEqual(["unused"]);
    expect(f.usage(asset)).toEqual([]);
    expect(f.usage(app)).toEqual([]);
    expect(f.usage(label)).toEqual([]);
  });
});

describe("triggers are not dependencies", () => {
  it("a label is not used by the playbook it starts, nor a detection by its label", () => {
    expect(dependents(c, label.id).total).toBe(0);
    expect(dependents(c, prod.id).direct.map((e) => e.id)).not.toContain(label.id);
    expect(reliers(c, pb.id)).toEqual([]);
    expect(reliers(c, label.id)).toEqual([]);
  });

  it("an alert action is relied on by the detections that trigger it", () => {
    const action = ent("acme", "adaptiveResponseAction", "sendtophantom");
    const det = ent("acme", "correlationSearch", "d");
    const cc = new Catalog({ ...bundle, entities: [action, det], edges: [E(det, "triggers", action)] });
    expect(reliers(cc, action.id).map((r) => r.entity.id)).toEqual([det.id]);
  });
});

describe("wording", () => {
  it("ids and ports without separators; Mission Control; poll intervals with a unit", () => {
    expect(isCodeNumber("id")).toBe(true);
    expect(isCodeNumber("soarRoleId")).toBe(true);
    expect(isCodeNumber("port")).toBe(true);
    expect(isCodeNumber("valid")).toBe(false);
    expect(isCodeNumber("support")).toBe(false);
    expect(propLabel("viaMissionControl")).toBe("Via Mission Control");
    expect(propLabel("pollIntervalMinutes")).toBe("Poll every");
    expect(numberWithUnit("pollIntervalMinutes", 5)).toBe("5 minutes");
  });
});

describe("the SOAR example query", () => {
  it("finds detection, label, playbook and asset in the demo catalog", () => {
    const ex = CYPHER_EXAMPLES.find((x) => x.title.startsWith("SOAR"))!;
    const r = runCypher(new Catalog(demoBundle()), ex.query);
    expect(r.rows.length).toBeGreaterThan(0);
  });
});
