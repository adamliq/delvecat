import initSqlJs from "./sqlite.testutil";
import { expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { catalogTables, EXAMPLES, fillDatabase, runQuery } from "./sql";

const search = (name: string, cron: string): Entity =>
  ({ id: `i:savedSearch:${name}`, type: "savedSearch", name, product: "splunk", instance: "i", properties: { cronSchedule: cron, isScheduled: true } });

it("finds searches run every 15 minutes or more often, in every cron form", async () => {
  const crons: Record<string, string> = {
    every: "* * * * *", step5: "*/5 * * * *", step30: "*/30 * * * *", range: "0-59/10 * * * *",
    list4: "7,22,37,52 * * * *", list2: "0,30 * * * *", hourly: "0 * * * *",
  };
  const bundle: CatalogBundle = {
    schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
    entities: Object.entries(crons).map(([n, c]) => search(n, c)),
    edges: [],
  };
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  fillDatabase(db, catalogTables(bundle));
  const sql = EXAMPLES.find((x) => x.title === "Searches scheduled every 15 minutes or more often")!.sql;
  expect(runQuery(db, sql).rows.map((r) => r[1]).sort()).toEqual(["every", "list4", "range", "step5"]);
});
