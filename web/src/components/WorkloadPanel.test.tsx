import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CHECK_RULES } from "../lib/checkRules";
import { CHECK_TITLES } from "../lib/findings";
import { REMEDIES, sectionOf } from "../lib/healthView";
import { pluralTypeLabel, typeGroup, typeLabel } from "../lib/labels";
import { markOf } from "../lib/marks";
import { ALL_PARTS } from "../lib/splunkBuild";
import { TYPE_CODES } from "../lib/typeCodes";
import {
  namedPool, poolText, poolUsers, ruleAction, ruleSchedule, rulesForSearch, rulesNaming, sortPools, sortRules, workloadOf, workloadSettings,
} from "../lib/workload";
import { serverGroups } from "../pages/ServerPanel";
import type { ServerRow } from "../lib/servers";
import { WorkloadPanel } from "./WorkloadPanel";

const e = (type: string, name: string, properties: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => ({
  id: `s:${type}:${name}`, instance: "s", type, name, product: "splunk", properties, ...extra,
});

const instance = {
  id: "s", name: "s", kind: "splunkEnterprise",
  properties: { workloadManagement: { enabled: true, defaultPool: "standard_perf", ingestPool: "ingest_pool", categories: { search: { cpuWeight: 70, memWeight: 70 } }, pools: 3, rules: 3 } },
};
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [instance],
  entities: [
    e("workloadPool", "ingest_pool", { category: "ingest", cpuWeight: 100, memWeight: 100, ingestPool: true }),
    e("workloadPool", "standard_perf", { category: "search", cpuWeight: 70, memWeight: 70, defaultPool: true, defaultCategoryPool: true, managementEnabled: true, status: { cpu_percent: 41.5, note: "x" } }),
    e("workloadPool", "high_perf", { category: "search", cpuWeight: 20, memWeight: 20, managementEnabled: true }),
    e("workloadRule", "abort_long", { predicate: "app=SA-ES AND runtime>30m", action: "abort", order: 3, apps: ["SA-ES"], runtime: ">30m" }),
    e("workloadRule", "soc", { predicate: "role=soc OR app=SA-ES", pool: "high_perf", order: 1, schedule: "always_on", roles: ["soc"], apps: ["SA-ES"] }),
    e("workloadRule", "daytime", { predicate: "role=analyst", pool: "gone_pool", action: "move", order: 2, schedule: "every_week", startTime: "08:00", endTime: "18:00", everyWeekDays: "1,2,3", roles: ["analyst"], users: ["user-1a2b3c4d"], excludes: ["index=_internal"] }),
    e("role", "soc", { workloadPool: "high_perf" }),
    e("role", "analyst", { workloadPool: "web_pool" }),
    e("app", "SA-ES"),
    e("savedSearch", "SA-ES/Detect", { workloadPool: "high_perf" }, { app: "SA-ES" }),
    e("savedSearch", "web/Plain", {}, { app: "web" }),
    e("dataModel", "web/Web", { acceleration: { workloadPool: "standard_perf" } }),
  ],
  edges: [],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);
const get = (id: string) => catalog.byId.get(id) as Entity;
const render = (el: ReactElement) => renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
const text = (html: string) => html.replace(/<[^>]+>/g, "").replace(/&gt;/g, ">").replace(/&#x27;/g, "'");

describe("workload types", () => {
  it("have labels, an area, a graph mark, a build part and checks with remedies", () => {
    expect(typeLabel("workloadPool")).toBe("Workload Pool");
    expect(pluralTypeLabel("workloadRule")).toBe("Workload Rules");
    expect(typeGroup("workloadPool")).toBe("Platform and access");
    expect(typeGroup("workloadRule")).toBe("Platform and access");
    expect(TYPE_CODES.workloadPool).toBe("WP");
    expect(TYPE_CODES.workloadRule).toBe("WR");
    expect(markOf("workloadPool").shape).toBe(markOf("role").shape);
    expect(ALL_PARTS).toContain("workloads");
    for (const id of ["workloadPoolMissing", "workloadRulePoolMissing", "workloadManagementOff", "workloadAbortsDetections"]) {
      expect(CHECK_TITLES[id], id).toBeTruthy();
      expect(CHECK_RULES[id], id).toBeDefined();
      expect(REMEDIES[id], id).toBeDefined();
      expect(sectionOf(id)).toBe("workload");
    }
  });
});

describe("workload lib", () => {
  it("reads the stack's settings, sorts pools by category and rules by order", () => {
    expect(workloadSettings(instance)).toMatchObject({ enabled: true, defaultPool: "standard_perf", categories: { search: { cpuWeight: 70 } } });
    expect(workloadSettings({ properties: {} })).toBeUndefined();
    const { pools, rules } = workloadOf(catalog, new Set(["s"]));
    expect(pools.map((p) => p.name)).toEqual(["high_perf", "standard_perf", "ingest_pool"]);
    expect(rules.map((r) => r.name)).toEqual(["soc", "daytime", "abort_long"]);
    expect(sortPools([]).length + sortRules([]).length).toBe(0);
  });
  it("says what pools and rules do", () => {
    expect(poolText(get("s:workloadPool:standard_perf"))).toBe("search · CPU 70 · memory 70 · default search pool");
    expect(poolText(get("s:workloadPool:ingest_pool"))).toBe("ingest · CPU 100 · memory 100 · ingest pool");
    expect(ruleAction(get("s:workloadRule:soc"))).toBe("→ high_perf");
    expect(ruleAction(get("s:workloadRule:daytime"))).toBe("move → gone_pool");
    expect(ruleAction(get("s:workloadRule:abort_long"))).toBe("abort");
    expect(ruleSchedule(get("s:workloadRule:soc"))).toBe("always");
    expect(ruleSchedule(get("s:workloadRule:daytime"))).toBe("every week 08:00–18:00, days 1,2,3");
  });
  it("finds what names a pool and the rules that name a role, pool or a search's app", () => {
    expect(namedPool(get("s:dataModel:web/Web"))).toBe("standard_perf");
    expect(namedPool(get("s:app:SA-ES"))).toBeUndefined();
    expect(poolUsers(catalog, get("s:workloadPool:high_perf")).map((x) => x.name).sort()).toEqual(["SA-ES/Detect", "soc"]);
    expect(rulesNaming(catalog, get("s:workloadPool:high_perf")).map((r) => r.name)).toEqual(["soc"]);
    expect(rulesNaming(catalog, get("s:role:analyst")).map((r) => r.name)).toEqual(["daytime"]);
    expect(rulesForSearch(catalog, get("s:savedSearch:SA-ES/Detect")).map((r) => r.name)).toEqual(["soc", "abort_long"]);
    expect(rulesForSearch(catalog, get("s:savedSearch:web/Plain"))).toEqual([]);
  });
});

describe("WorkloadPanel", () => {
  it("shows a pool's weights, status numbers, who names it and the rules into it", () => {
    const t = text(render(<WorkloadPanel catalog={catalog} entity={get("s:workloadPool:high_perf")} />));
    expect(t).toContain("Workload pool");
    expect(t).toContain("search · CPU 20 · memory 20");
    expect(t).toContain("soc");
    expect(t).toContain("Rules into it");
    const sp = text(render(<WorkloadPanel catalog={catalog} entity={get("s:workloadPool:standard_perf")} />));
    expect(sp).toContain("cpu percent 41.5");
    expect(sp).not.toContain("note");
  });
  it("shows a rule's predicate, action and what it names, and a missing pool", () => {
    const html = render(<WorkloadPanel catalog={catalog} entity={get("s:workloadRule:daytime")} />);
    const t = text(html);
    expect(t).toContain("role=analyst");
    expect(t).toContain("Move the search to gone_pool");
    expect(t).toContain("not a pool on this stack");
    expect(t).toContain("every week 08:00–18:00");
    expect(t).toContain("user-1a2b3c4d");
    expect(t).toContain("index=_internal");
    expect(html).toMatch(/<a [^>]*href="[^"]*role[^"]*analyst"[^>]*>analyst<\/a>/);
  });
  it("shows a role's or search's pool and the rules that name it, and nothing on other objects", () => {
    const role = text(render(<WorkloadPanel catalog={catalog} entity={get("s:role:analyst")} />));
    expect(role).toContain("Default workload pool");
    expect(role).toContain("web_pool ! not a pool on this stack");
    expect(role).toContain("daytime");
    const search = text(render(<WorkloadPanel catalog={catalog} entity={get("s:savedSearch:SA-ES/Detect")} />));
    expect(search).toContain("Workload pool");
    expect(search).toContain("high_perf");
    expect(search).toContain("Rules naming its app");
    expect(render(<WorkloadPanel catalog={catalog} entity={get("s:savedSearch:web/Plain")} />)).toBe("");
    expect(render(<WorkloadPanel catalog={catalog} entity={get("s:app:SA-ES")} />)).toBe("");
  });
});

describe("Servers page Workload section", () => {
  it("lists workload management's state, pools and rules for the stack built there", () => {
    const row = { key: "s", name: "s", roles: [], otherVersions: [], built: [instance], states: [], streams: [], stacks: ["s"], indexes: [], serverClasses: [], apps: [], managedBy: [], checks: [], objects: [] } as unknown as ServerRow;
    const groups = new Map(serverGroups(row, { catalog, stackName: (id) => id }));
    const facts = groups.get("Workload management");
    expect(facts).toBeDefined();
    const byLabel = new Map(facts!.map((f) => [f.label, f.text]));
    expect(byLabel.get("Workload management")).toBe("on");
    expect(byLabel.get("Pools (3)")).toContain("high_perf · search · CPU 20 · memory 20 · 2 objects name it");
    expect(byLabel.get("Rules, in order (3)")).toBe("soc · → high_perf, daytime · move → gone_pool, abort_long · abort");
  });
});
