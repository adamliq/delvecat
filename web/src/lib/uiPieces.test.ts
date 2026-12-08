import { describe, expect, it } from "vitest";
import type { Entity, EntityType } from "../generated/catalog";
import { sortRows, type Column } from "../components/DataTable";
import { coverageSummary, partRows } from "./buildReport";
import { checkTitle, countFindings, filterFindings, findings, menuCountSteps, NO_OWNER, sortFindings } from "./findings";

const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
  ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra });

describe("sortable tables", () => {
  const col: Column<{ n?: number; s: string }> = { label: "n", value: (r) => r.n };
  const rows = [{ n: 10, s: "a" }, { s: "b" }, { n: 2, s: "c" }, { n: 33, s: "d" }];
  it("sorts numbers numerically and keeps empty values last both ways", () => {
    expect(sortRows(rows, col, "ascending").map((r) => r.s)).toEqual(["c", "a", "d", "b"]);
    expect(sortRows(rows, col, "descending").map((r) => r.s)).toEqual(["d", "a", "c", "b"]);
  });
  it("sorts text naturally", () => {
    const t: Column<string> = { label: "t", value: (r) => r };
    expect(sortRows(["web10", "web2", "Web1"], t, "ascending")).toEqual(["Web1", "web2", "web10"]);
  });
});

describe("findings", () => {
  const token = ent("authToken", "t1", { app: "search", health: { status: "critical", checks: [
    { check: "tokenNoOwner", status: "critical", message: "Its user no longer exists" },
    { check: "tokenStale", status: "warning", message: "Not used for 120 days" },
  ] } });
  const idx = ent("index", "web", { health: { status: "warning", checks: [{ check: "retentionBySize", status: "warning", message: "Uses 95%" }] } });
  const all = findings([token, idx, ent("index", "ok")]);
  it("lists every check, critical first", () => {
    expect(all.map((f) => f.check)).toEqual(["tokenNoOwner", "retentionBySize", "tokenStale"]);
    expect(checkTitle("tokenNoOwner")).toBe("Token without a user");
    expect(checkTitle("brandNew")).toBe("brandNew");
  });
  it("filters by severity, check, area, app and text", () => {
    expect(filterFindings(all, { status: "warning" })).toHaveLength(2);
    expect(filterFindings(all, { area: "Data" }).map((f) => f.entity.name)).toEqual(["web"]);
    expect(filterFindings(all, { app: "search", text: "120 days" }).map((f) => f.check)).toEqual(["tokenStale"]);
  });
  it("finds by the finding's title, app and owner, and filters by owner", () => {
    expect(filterFindings(all, { text: "token without" }).map((f) => f.check)).toEqual(["tokenNoOwner"]);
    expect(filterFindings(all, { text: "SEARCH" })).toHaveLength(2);
    const owned = findings([ent("index", "a", { owner: "bob", health: idx.health }), ent("index", "b", { annotations: { owners: ["team-x"] }, health: idx.health }), idx]);
    expect(filterFindings(owned, { owner: "team-x" }).map((f) => f.entity.name)).toEqual(["b"]);
    expect(filterFindings(owned, { text: "bob" }).map((f) => f.entity.name)).toEqual(["a"]);
    expect(filterFindings(owned, { owner: NO_OWNER }).map((f) => f.entity.name)).toEqual(["web"]);
  });
  it("counts without sorting, and sorts any list the same way", () => {
    expect(countFindings([token, idx, ent("index", "ok")])).toBe(3);
    const steps = menuCountSteps([token, idx, ent("index", "ok")]);
    let r = steps.next();
    while (!r.done) r = steps.next();
    expect(r.value.findings).toBe(3);
    expect(r.value.critical).toBe([token, idx].filter((e) => e.health?.status === "critical").length);
    expect(sortFindings([...all].reverse()).map((f) => f.check)).toEqual(all.map((f) => f.check));
  });
});

describe("build report", () => {
  const rows = partRows([
    { connector: "splunk.authTokens", status: "ok", counts: { entities: 6 }, durationSecs: 0.4 } as never,
    { connector: "splunk.spl2", status: "skipped", message: "not available: orchestrator" },
    { connector: "enterpriseSecurity.queues", status: "failed", message: "boom" },
    { connector: "health", status: "ok" },
    { connector: "splunkbase.versions", status: "skipped", message: "not available: the Splunkbase Version Catalog app's catalogue is empty (enable its input)" },
  ]);
  it("names parts as the Build page does", () => {
    expect(rows.map((r) => [r.area, r.part, r.status])).toEqual([
      ["Splunk", "Authentication tokens (never their values)", "ok"],
      ["Splunk", "SPL2 modules, datasets and connections (Splunk 10+)", "skipped"],
      ["Enterprise Security", "Queues", "failed"],
      ["Processing", "Health and usage", "ok"],
      ["Splunkbase Version Catalog", "Versions", "skipped"],
    ]);
    expect(rows[0].objects).toBe(6);
    expect(rows[0].seconds).toBe(0.4);
    expect(coverageSummary(rows)).toBe("2 read, 2 skipped, 1 failed");
  });
});
