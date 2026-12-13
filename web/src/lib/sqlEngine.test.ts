import sqlite3InitModule, { type Sqlite3Static } from "@sqlite.org/sqlite-wasm";
import initSqlJs from "./sqlite.testutil";
import { beforeAll, describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { catalogTables, EDGE_INDEXES, EXAMPLES, fillDatabase, needsEdgeIndexes, runQuery, schemaStatements, tableIndexes, tablesIn } from "./sql";
import { formatSql } from "./sqlEditor";
import { fileFor, splitStatements, SqlEngine } from "./sqlEngine";

const bundle = demoBundle();

let sqlite3: Sqlite3Static;
beforeAll(async () => {
  sqlite3 = await sqlite3InitModule();
});

/** Fill every table the way the console does: JSON batches, then indexes. */
function filled(b: CatalogBundle = bundle) {
  const tables = catalogTables(b);
  const e = SqlEngine.open(sqlite3, "k1", schemaStatements(tables), null, "test");
  for (const t of tables) {
    for (let i = 0; i < t.rows.length; i += 50) e.insertJson(t.name, t.columns.length, JSON.stringify(t.rows.slice(i, i + 50)));
    e.finish(t.name, tableIndexes(t), t.rows.length);
  }
  e.index("edges", EDGE_INDEXES);
  return { e, tables };
}

describe("splitStatements", () => {
  it("splits where SQLite says a statement ends", () => {
    expect(splitStatements(sqlite3, "SELECT ';'; SELECT 2;")).toEqual(["SELECT ';';", " SELECT 2;"]);
    expect(splitStatements(sqlite3, "SELECT 1")).toEqual(["SELECT 1"]);
    expect(splitStatements(sqlite3, "  ;  ;")).toEqual([]);
  });

  it("leaves out parts that are only comments", () => {
    expect(splitStatements(sqlite3, "SELECT ';'; SELECT 2;\n-- done\n")).toEqual(["SELECT ';';", " SELECT 2;"]);
    expect(splitStatements(sqlite3, "SELECT 1; /* x */;")).toEqual(["SELECT 1;"]);
    expect(splitStatements(sqlite3, "-- a\n/* b */ -- c")).toEqual([]);
    expect(splitStatements(sqlite3, "-- first\nSELECT '--';")).toEqual(["-- first\nSELECT '--';"]);
  });
});

describe("SqlEngine", () => {
  it("fills from JSON batches with the same values as the rows", () => {
    const { e, tables } = filled();
    const ent = tables.find((t) => t.name === "entities")!;
    const r = e.query("SELECT * FROM entities ORDER BY rowid LIMIT 3");
    expect(r.columns).toEqual(ent.columns.map((c) => c.name));
    expect(r.rows).toEqual(ent.rows.slice(0, 3));
    expect(e.query("SELECT count(*) FROM edges").rows[0][0]).toBe(bundle.edges.length);
    expect(e.info.loaded.entities).toBe(ent.rows.length);
    expect(e.info.indexed).toEqual(["edges"]);
  });

  it("gives the same results filled from JSON batches as filled row by row, for every example query", async () => {
    expect(bundle.entities.length).toBeGreaterThan(1000);
    const { e } = filled();
    const SQL = await initSqlJs();
    const old = new SQL.Database();
    fillDatabase(old, catalogTables(bundle));
    let nonEmpty = 0;
    for (const x of EXAMPLES) {
      const before = runQuery(old, x.sql);
      const now = e.query(x.sql);
      if (before.rows.length) expect(now.columns, x.title).toEqual(before.columns);
      expect(now.rows, x.title).toEqual(before.rows);
      if (now.rows.length) nonEmpty++;
    }
    expect(nonEmpty).toBeGreaterThan(EXAMPLES.length / 2);
  });

  it("returns the last statement that has columns", () => {
    const { e } = filled();
    const r = e.query("SELECT 1 AS a; SELECT 2 AS b, 3 AS c;");
    expect(r.columns).toEqual(["b", "c"]);
    expect(r.rows).toEqual([[2, 3]]);
  });

  it("runs a query followed by a comment, and gives it as CSV", async () => {
    const { e } = filled();
    expect(e.query("SELECT 7 AS n;\n-- later").rows).toEqual([[7]]);
    expect(e.query("SELECT 8 AS n; /* x */;").rows).toEqual([[8]]);
    expect((await e.csv("SELECT 9 AS n;\n-- later").text()).replace(/^﻿/, "")).toBe('"n"\n"9"\n');
  });

  it("gives the same results for every example once formatted", () => {
    const { e } = filled();
    for (const x of EXAMPLES) expect(e.query(formatSql(x.sql)).rows, x.title).toEqual(e.query(x.sql).rows);
  });

  it("cannot be changed by a query", () => {
    const { e } = filled();
    for (const sql of [
      "DELETE FROM entities",
      "DROP TABLE edges",
      "PRAGMA query_only = 0; DELETE FROM entities",
      "ATTACH ':memory:' AS x",
      "CREATE TEMP TABLE t (a)",
    ]) {
      expect(() => e.query(sql), sql).toThrow();
    }
    expect(e.query("SELECT count(*) FROM entities").rows[0][0]).toBeGreaterThan(0);
    expect(e.query("PRAGMA table_info(edges)").rows.map((r) => r[1])).toEqual(["from_id", "to_id", "type", "origin"]);
  });

  it("empties a table whose fill did not finish", () => {
    const { e } = filled();
    e.clear("labels");
    expect(e.query("SELECT count(*) FROM labels").rows[0][0]).toBe(0);
    expect(e.info.loaded.labels).toBeDefined(); // the page refills it; the record goes on refill
  });

  it("starts in memory when no storage is given, and says why", () => {
    const e = SqlEngine.open(sqlite3, "k", ["CREATE TABLE a (x)"], null, "no storage here");
    expect(e.info).toEqual({ saved: false, memoryReason: "no storage here", loaded: {}, indexed: [] });
  });

  it("reopens the saved copy for the same catalog, and starts again otherwise", () => {
    const { pool, files } = fakePool();
    const schema = ["CREATE TABLE entities (id TEXT)"];

    const first = SqlEngine.open(sqlite3, "k1", schema, pool);
    expect(first.info).toMatchObject({ saved: true, loaded: {} });
    first.insertJson("entities", 1, '[["a"],["b"]]');
    first.finish("entities", [], 2);
    first.index("edges", []);

    const again = SqlEngine.open(sqlite3, "k1", schema, pool);
    expect(again.info).toEqual({ saved: true, loaded: { entities: 2 }, indexed: ["edges"] });
    expect(again.query("SELECT count(*) AS n FROM entities").rows).toEqual([[2]]);

    // a write that did not finish (the page closed): the copy may be damaged, so start again
    files.get(fileFor("k1"))!.exec("PRAGMA query_only = 0; INSERT OR REPLACE INTO delvecat_meta VALUES ('writing', '1')");
    const damaged = SqlEngine.open(sqlite3, "k1", schema, pool);
    expect(damaged.info.loaded).toEqual({});
    expect(damaged.query("SELECT count(*) AS n FROM entities").rows).toEqual([[0]]);
  });

  it("keeps the two most recently used catalogs (e.g. all stacks and one stack)", async () => {
    const { pool, files } = fakePool();
    const schema = ["CREATE TABLE entities (id TEXT)"];
    const fill = (key: string) => {
      const e = SqlEngine.open(sqlite3, key, schema, pool);
      if (!e.info.loaded.entities) {
        e.insertJson("entities", 1, '[["x"]]');
        e.finish("entities", [], 1);
      }
      return e;
    };
    const tick = () => new Promise((r) => setTimeout(r, 2));
    fill("all"); await tick();
    fill("stack-a"); await tick();
    expect(SqlEngine.open(sqlite3, "all", schema, pool).info.loaded).toEqual({ entities: 1 }); // switching back: kept
    await tick();
    fill("stack-b"); // a third: the least recently used (stack-a) goes
    expect([...files.keys()].sort()).toEqual([fileFor("all"), fileFor("stack-b")].sort());
    files.set("/delvecat-sql.sqlite3", new sqlite3.oo1.DB(":memory:")); // left by 0.45
    SqlEngine.open(sqlite3, "all", schema, pool);
    expect(files.has("/delvecat-sql.sqlite3")).toBe(false);
  });

  it("returns at most a limit of rows, counts them all, and gives them all as CSV", async () => {
    const { e } = filled();
    const sql = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500) SELECT i, '=x' || i AS t FROM n";
    const r = e.query(sql, 1000);
    expect(r.rows).toHaveLength(1000);
    expect(r.total).toBe(2500);
    const csv = await e.csv(sql).text();
    const lines = csv.replace(/^\ufeff/, "").trim().split("\n");
    expect(lines).toHaveLength(2501);
    expect(lines[0]).toBe('"i","t"');
    expect(lines[2500]).toBe(`"2500","'=x2500"`);
  });
});

/** A stand-in for the OPFS pool: named files that outlive close(). */
function fakePool() {
  type Db = InstanceType<typeof sqlite3.oo1.DB>;
  const files = new Map<string, Db>();
  const realClose = new Map<Db, () => void>();
  const keep = (db: Db) => {
    if (!realClose.has(db)) {
      realClose.set(db, db.close.bind(db));
      Object.assign(db, { close: () => undefined });
    }
    return db;
  };
  const pool = {
    getFileNames: () => [...files.keys()],
    OpfsSAHPoolDb: function (name: string) {
      let db = files.get(name);
      if (!db) files.set(name, (db = new sqlite3.oo1.DB(":memory:")));
      return keep(db);
    },
    unlink: (name: string) => {
      const db = files.get(name);
      if (db) (realClose.get(db) ?? (() => db.close()))();
      return files.delete(name);
    },
  } as unknown as Parameters<typeof SqlEngine.open>[3];
  return { pool, files };
}

describe("depends view", () => {
  it("puts dependencies one way round and walks upstream", () => {
    const { e, tables } = filled();
    expect(tablesIn("SELECT * FROM depends", tables).map((t) => t.name)).toEqual(["edges"]);
    expect(needsEdgeIndexes("SELECT * FROM depends")).toBe(true);
    const reads = e.query("SELECT count(*) FROM edges WHERE type = 'reads'").rows[0][0];
    const feeds = e.query("SELECT count(*) FROM edges WHERE type = 'feeds'").rows[0][0];
    expect(e.query("SELECT count(*) FROM depends WHERE type = 'reads'").rows[0][0]).toBe(reads);
    // feeds: the index depends on the sourcetype that feeds it (reversed)
    expect(e.query("SELECT count(*) FROM depends d JOIN edges x ON x.type = 'feeds' AND d.object_id = x.to_id AND d.on_id = x.from_id").rows[0][0]).toBe(feeds);
    for (const title of ["Everything an object depends on", "Everything that depends on an object", "Indexes behind the most dashboards"]) {
      expect(e.query(EXAMPLES.find((x) => x.title.startsWith(title))!.sql).rows.length, title).toBeGreaterThan(0);
    }
  });
});


describe("the apps and Splunkbase versions example", () => {
  it("lists each Splunk server's apps with the installed and latest Splunkbase version", () => {
    const { e } = filled();
    const sql = EXAMPLES.find((x) => x.title.startsWith("Apps on each Splunk server"))!.sql;
    const r = e.query(sql);
    expect(r.columns).toEqual(["server", "splunk_version", "app", "splunkbase_title", "installed_version", "splunkbase_version", "update_available", "compatible_with_this_splunk", "disabled"]);
    const es = r.rows.find((x) => x[0] === "Acme search head" && x[2] === "DA-ESS-ContentUpdate")!;
    expect(es.slice(4, 7)).toEqual(["1.0.0", "5.18.0", "yes"]);
    // Apps Splunkbase does not know are listed too, after those it does.
    expect(r.rows.some((x) => x[0] === "Acme search head" && x[5] === null)).toBe(true);
    expect(r.rows.every((x) => !["SOAR (soar)", "UBA (uba)"].includes(x[0] as string))).toBe(true);
  });
});

describe("the deployment server apps example", () => {
  it("lists each deployment server's apps with their version", () => {
    const { e } = filled();
    const r = e.query(EXAMPLES.find((x) => x.title.startsWith("Deployment server apps"))!.sql);
    expect(r.columns.slice(0, 6)).toEqual(["deployment_server", "app", "label", "app_version", "splunkbase_title", "splunkbase_version"]);
    const linux = r.rows.filter((x) => x[1] === "acme_linux_inputs");
    // On the deployment server, and passed on to the EU one below it.
    expect(linux.map((x) => x[0]).sort()).toEqual(["Acme EU deployment server", "Acme deployment server"]);
    expect(linux.every((x) => x[3] === "2.3.0")).toBe(true);
    expect(r.rows.every((x) => ["Acme deployment server", "Acme EU deployment server"].includes(x[0] as string))).toBe(true);
  });
});
