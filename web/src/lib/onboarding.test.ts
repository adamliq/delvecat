import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { hostInputs } from "./hostInputs";
import { onboardingSteps } from "./onboarding";
import { modelFeeders, similarSchemas } from "./schema";

const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}, instance = "i"): Entity =>
  ({ id: `${instance}:${type}:${name}`, type, name, product: "splunk", instance, ...extra });
const E = (a: Entity, type: Edge["type"], b: Entity): Edge => ({ from: a.id, to: b.id, type });
const fld = (st: string, n: string) => ent("field", `${st}/${n}`, { displayName: n, properties: { sourcetype: st, field: n } });

const good = ent("sourcetype", "fw", {
  properties: {
    observed: { eventCount: 5000, lastSeen: "2026-01-01T00:00:00Z" },
    parsing: { LINE_BREAKER: "([\\r\\n]+)", SHOULD_LINEMERGE: false, TRUNCATE: 10000, TIME_PREFIX: "^", TIME_FORMAT: "%s", MAX_TIMESTAMP_LOOKAHEAD: 20 },
  },
});
const bad = ent("sourcetype", "app", {
  properties: { observed: { eventCount: 10 }, parsing: { SHOULD_LINEMERGE: true } },
  health: { status: "warning", checks: [{ check: "timestampFallback", status: "warning", message: "No usable timestamp" }] },
});
const goodCopy = ent("sourcetype", "fw", {}, "j");
const fwF = [fld("fw", "src_ip"), fld("fw", "action")];
const appF = [fld("app", "src_ip"), fld("app", "action"), fld("app", "user")];
const tag = ent("tag", "network");
const dm = ent("dataModel", "Network_Traffic", { properties: { datasets: [{ name: "All_Traffic", fields: ["All_Traffic.src_ip", "All_Traffic.dest_ip", "All_Traffic.action"] }] } });
const search = ent("savedSearch", "s");
const host = ent("host", "web01");
const client = ent("deploymentClient", "web01");
const app = ent("deploymentApp", "web_inputs");
const input = ent("input", "web_inputs:monitor:///var/log/fw.log", { properties: { stanza: "monitor:///var/log/fw.log" } });
const idx = ent("index", "net");
const lone = ent("host", "db01");

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }, { id: "j", name: "j", kind: "splunkEnterprise" }],
  entities: [good, bad, goodCopy, ...fwF, ...appF, tag, dm, search, host, client, app, input, idx, lone],
  edges: [
    ...fwF.map((f) => E(good, "contains", f)), ...appF.map((f) => E(bad, "contains", f)),
    E(tag, "mapsTo", good), E(dm, "uses", tag), E(search, "reads", good),
    E(client, "sameMachine", host), E(app, "deploys", client), E(app, "deploys", input),
    E(input, "feeds", good), E(input, "feeds", idx),
    E(lone, "feeds", good), E(lone, "feeds", idx),
  ],
};
const c = new Catalog(bundle);

describe("onboarding", () => {
  it("marks every step of a well onboarded sourcetype done", () => {
    expect(onboardingSteps(c, good).map((s) => [s.key, s.state])).toEqual([
      ["events", "done"], ["parsing", "done"], ["time", "done"], ["fields", "done"], ["cim", "done"], ["used", "done"],
    ]);
  });

  it("names unset parsing settings, timestamp findings, no data model and no readers", () => {
    const s = Object.fromEntries(onboardingSteps(c, bad).map((x) => [x.key, x]));
    expect(s.parsing.state).toBe("todo");
    expect(s.parsing.detail).toContain("LINE_BREAKER");
    expect(s.parsing.detail).toContain("SHOULD_LINEMERGE is on");
    expect(s.time.state).toBe("todo");
    expect(s.cim.state).toBe("todo");
    expect(s.used.state).toBe("todo");
  });

  it("lists a data model's feeders with the model fields each lacks", () => {
    expect(modelFeeders(c, dm).map((f) => [f.sourcetype.name, f.missing])).toEqual([["fw", ["dest_ip"]]]);
  });

  it("leaves the same sourcetype on another stack out of similar schemas", () => {
    expect(similarSchemas(c, good).map((r) => r.entity.id)).not.toContain(goodCopy.id);
  });

  it("finds a host's inputs through its machine's deployment client, else by sourcetype", () => {
    const [r] = hostInputs(c, host);
    expect([r.path, r.how, r.via?.id, r.sourcetypes.map((x) => x.name), r.indexes.map((x) => x.name)])
      .toEqual(["monitor:///var/log/fw.log", "deployed", client.id, ["fw"], ["net"]]);
    expect(hostInputs(c, lone).map((x) => x.how)).toEqual(["sourcetype"]);
    expect(hostInputs(c, client).map((x) => x.input.id)).toEqual([input.id]);
  });
});
