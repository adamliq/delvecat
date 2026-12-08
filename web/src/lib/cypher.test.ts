import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { CYPHER_EXAMPLES, CypherError, runCypher } from "./cypher";

const ent = (id: string, properties: Record<string, unknown> = {}, extra: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties, ...extra } as unknown as Entity;
};
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }, { id: "ds", name: "ds-1", kind: "splunkEnterprise", properties: { deploymentTier: 1 } }],
  entities: [
    ent("s:role:admin"), ent("s:role:power"), ent("s:role:user"), ent("s:user:alice"), ent("s:authGroup:ops"),
    ent("s:capability:edit_roles", { risk: "high" }), ent("s:capability:search"),
    ent("s:index:main"), ent("s:index:web"), ent("s:index:_internal"),
    ent("s:savedSearch:errors", {}, { app: "search" }), ent("s:dashboard:ops"), ent("s:app:search"),
    ent("ds:serverClass:linux"), ent("ds:deploymentApp:inputs"), ent("ds:deploymentClient:web01"),
  ],
  edges: [
    { from: "s:role:admin", to: "s:role:power", type: "inherits" }, { from: "s:role:power", to: "s:role:user", type: "inherits" },
    { from: "s:role:admin", to: "s:capability:edit_roles", type: "grantsAccess" }, { from: "s:role:user", to: "s:capability:search", type: "grantsAccess" },
    { from: "s:role:power", to: "s:index:main", type: "grantsAccess" },
    { from: "s:user:alice", to: "s:role:power", type: "memberOf" }, { from: "s:authGroup:ops", to: "s:role:power", type: "memberOf" },
    { from: "s:savedSearch:errors", to: "s:index:main", type: "reads" }, { from: "s:dashboard:ops", to: "s:index:main", type: "reads" },
    { from: "s:app:search", to: "s:savedSearch:errors", type: "contains" }, { from: "s:app:search", to: "s:dashboard:ops", type: "contains" },
    { from: "ds:serverClass:linux", to: "ds:deploymentApp:inputs", type: "deploys" },
    { from: "ds:deploymentClient:web01", to: "ds:serverClass:linux", type: "memberOf" },
  ],
} as unknown as CatalogBundle;
const c = new Catalog(bundle);
const run = (q: string) => runCypher(c, q);

describe("cypher", () => {
  it("starts from an object WHERE names, and still applies WHERE exactly", () => {
    // Started from every index, this would look at more than 12 steps.
    const q = 'MATCH (x)-[:reads]->(i:index)<-[:reads]-(y) WHERE x.name = "errors" AND y.name <> x.name RETURN y.name';
    expect(runCypher(c, q, { maxSteps: 12 }).rows).toEqual([["ops"]]);
    expect(run('MATCH (x)-[:reads]->(i:index) WHERE x.name = "ERRORS" RETURN i.name').rows).toEqual([]);
  });
  it("groups by objects and values, and counts distinct objects", () => {
    expect(run("MATCH (x)-[:reads]->(i:index) RETURN i, count(DISTINCT x) AS n").rows.map((r) => [(r[0] as Entity).name, r[1]])).toEqual([["main", 2]]);
    expect(run("MATCH (a:app)-[:contains]->(x)-[:reads]->(i) RETURN a.name, i.name, count(*) AS n").rows).toEqual([["search", "main", 2]]);
    expect(run("MATCH (r:role)-[:grantsAccess|memberOf]-(x) RETURN count(DISTINCT r) AS roles, count(x) AS n").rows).toEqual([[3, 5]]);
  });
  it("matches labels, properties and directions", () => {
    const r = run('MATCH (r:role)-[:grantsAccess]->(c:capability) WHERE c.risk = "high" RETURN r.name, c.name');
    expect(r.columns).toEqual(["r.name", "c.name"]);
    expect(r.rows).toEqual([["admin", "edit_roles"]]);
    expect(run("MATCH (i:Index {name: 'MAIN'})<-[:READS]-(x) RETURN x.name ORDER BY x.name").rows).toEqual([["errors"], ["ops"]]);
  });

  it("walks several hops and variable length paths", () => {
    expect(run('MATCH (i:index {name: "main"})<-[:grantsAccess]-(r:role)<-[:memberOf]-(m) RETURN m.name, labels(m) AS kind ORDER BY m.name').rows)
      .toEqual([["alice", ["user"]], ["ops", ["authGroup"]]]);
    expect(run('MATCH (r:role {name: "admin"})-[:inherits*1..5]->(p:role) RETURN p.name ORDER BY p.name').rows).toEqual([["power"], ["user"]]);
    expect(run('MATCH (r:role {name: "admin"})-[:inherits*2]->(p) RETURN p.name').rows).toEqual([["user"]]);
  });

  it("aggregates, distinct, order, skip and limit", () => {
    expect(run("MATCH (x)-[:reads]->(i:index) RETURN i.name AS index, count(*) AS readers").rows).toEqual([["main", 2]]);
    expect(run("MATCH (a:app)-[:contains]->(o) RETURN a.name, collect(o.name) AS objects").rows).toEqual([["search", ["errors", "ops"]]]);
    expect(run("MATCH (r:role) RETURN r.name ORDER BY r.name DESC SKIP 1 LIMIT 1").rows).toEqual([["power"]]);
    expect(run("MATCH (r:role)-[:inherits*1..3]->(p) RETURN DISTINCT p.name ORDER BY p.name").rows).toEqual([["power"], ["user"]]);
    expect(run("MATCH (n) RETURN count(*) AS all").rows[0][0]).toBeGreaterThan(15);
  });

  it("pattern tests and string operators in WHERE", () => {
    expect(run("MATCH (i:index) WHERE NOT (i)<-[:reads]-() AND NOT i.name STARTS WITH '_' RETURN i.name").rows).toEqual([["web"]]);
    expect(run("MATCH (n) WHERE n.name CONTAINS 'ROLE' OR n.name =~ 'we.*' RETURN n.name ORDER BY n.name").rows).toEqual([["edit_roles"], ["web"], ["web01"]]);
    expect(run("MATCH (n:role) WHERE n.name IN ['admin', 'user'] RETURN n.name ORDER BY n.name").rows).toEqual([["admin"], ["user"]]);
    expect(run("MATCH (s:savedSearch) WHERE s.owner IS NULL AND s.app = 'search' RETURN s.name").rows).toEqual([["errors"]]);
  });

  it("includes deployment servers and their links", () => {
    const r = run("MATCH (ds:deploymentServer)-[:has]->(c:serverClass)-[:deploys]->(a:deploymentApp) RETURN ds.name, c.name, a.name");
    expect(r.rows).toEqual([["ds-1", "linux", "inputs"]]);
    expect(run("MATCH (cl:deploymentClient)-[:clientOf]->(ds:DeploymentServer) RETURN cl.name, ds.name").rows).toEqual([["web01", "ds-1"]]);
    expect(r.nodeIds).toContain("deploymentServer:ds");
  });

  it("says what is wrong, and stops a query that looks at too much", () => {
    expect(() => run("MATCH (n RETURN n")).toThrow(CypherError);
    expect(() => run("RETURN 1")).toThrow(/starts with MATCH/);
    expect(() => run("MATCH (n) RETURN m")).toThrow(/not defined/);
    // A missing value before the next clause is named as such, where it is missing.
    expect(() => run("MATCH (n)\nWHERE n.name = \nRETURN n")).toThrow(/Expected a value \(found "RETURN"\)/);
    expect(() => runCypher(c, "MATCH (a)-[*1..6]-(b) RETURN count(*)", { maxSteps: 50 })).toThrow(/too much/);
  });

  it("every example parses and runs", () => {
    for (const ex of CYPHER_EXAMPLES) expect(() => run(ex.query), ex.title).not.toThrow();
  });
});

describe("cypher: same machine", () => {
  const e2 = (id: string): Entity => { const [instance, type, name] = id.split(":"); return { id, instance, type, name, product: "splunk", properties: {} } as unknown as Entity; };
  const cat = new Catalog({
    schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
    entities: [e2("s:host:dmz01"), e2("s:streamForwarder:DMZ01.corp"), e2("s:forwarder:dmz01"), e2("s:host:web02")],
    // As the build links them (ingestion machines.py).
    edges: [
      { from: "s:forwarder:dmz01", to: "s:streamForwarder:DMZ01.corp", type: "sameMachine" },
      { from: "s:forwarder:dmz01", to: "s:host:dmz01", type: "sameMachine" },
      { from: "s:streamForwarder:DMZ01.corp", to: "s:host:dmz01", type: "sameMachine" },
    ],
  } as unknown as CatalogBundle);
  it("follows sameMachine from a host to its Stream forwarder and forwarder", () => {
    expect(runCypher(cat, "MATCH (h:host)-[:sameMachine]-(s:streamForwarder) RETURN h.name, s.name").rows).toEqual([["dmz01", "DMZ01.corp"]]);
    expect(runCypher(cat, "MATCH (s:streamForwarder)-[:sameMachine]-(x) RETURN labels(x) AS kind ORDER BY kind").rows).toEqual([[["forwarder"]], [["host"]]]);
    expect(runCypher(cat, "MATCH (h:host) WHERE NOT (h)-[:sameMachine]-(:streamForwarder) RETURN h.name").rows).toEqual([["web02"]]);
  });
});
