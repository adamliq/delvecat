import { describe, expect, it } from "vitest";
import { chartSpec, lineScale } from "../components/SqlChart";
import type { Table } from "./sql";
import { EXAMPLES } from "./sql";
import { explainError, formatSql, jsonPaths, suggestions, tokenize, wordAt } from "./sqlEditor";
import { EXAMPLE_INFO } from "./sqlExamples";
import * as store from "./sqlStore";

const tables: Table[] = [
  { name: "entities", doc: "", columns: [{ name: "id", type: "TEXT" }, { name: "type", type: "TEXT" }, { name: "last_used", type: "TEXT" }, { name: "settings", type: "TEXT" }], rows: [[], []] },
  { name: "edges", doc: "", columns: [{ name: "from_id", type: "TEXT" }, { name: "to_id", type: "TEXT" }], rows: [] },
] as unknown as Table[];

describe("editor helpers", () => {
  it("tokenizes keywords, strings, tables and columns, keeping every character", () => {
    const sql = "SELECT type, count(*) FROM entities WHERE type = 'index' -- note";
    const tokens = tokenize(sql, tables);
    expect(tokens.map((t) => t.text).join("")).toBe(sql);
    const kind = (text: string) => tokens.find((t) => t.text === text)?.kind;
    expect([kind("SELECT"), kind("count"), kind("entities"), kind("type"), kind("'index'"), kind("-- note")])
      .toEqual(["keyword", "function", "table", "column", "string", "comment"]);
  });
  it("formats clauses on their own lines, leaving strings alone", () => {
    expect(formatSql("select type from entities where type = 'a where b' and disabled = 0 order by type"))
      .toBe("SELECT type\nFROM entities\nWHERE type = 'a where b'\n  AND disabled = 0\nORDER BY type;");
  });
  it("keeps line comments on their own line, and strings and comments exactly as written", () => {
    expect(formatSql("-- note\nselect type from entities")).toBe("-- note\nSELECT type\nFROM entities;");
    expect(formatSql("select   name -- the  name\n  from entities where name = 'a  b'"))
      .toBe("SELECT name -- the  name\nFROM entities\nWHERE name = 'a  b';");
    expect(formatSql(`select "two  words" from entities /* a  b */ where x = 1`))
      .toBe(`SELECT "two  words"\nFROM entities /* a  b */\nWHERE x = 1;`);
    // a comment at the end is not given the closing semicolon
    expect(formatSql("select 1 -- done")).toBe("SELECT 1 -- done");
    for (const x of EXAMPLES) {
      const f = formatSql(x.sql);
      // what is left once comments go is the same query (whitespace aside), and every comment stays
      const strip = (s: string) => s.replace(/--[^\n]*|\s+|;$/g, "").toLowerCase();
      expect(strip(f), x.title).toBe(strip(x.sql));
      for (const c of x.sql.match(/--[^\n]*/g) ?? []) expect(f, x.title).toContain(`${c}\n`);
      expect(formatSql(f), x.title).toBe(f); // formatting again changes nothing
    }
  });
  it("starts a comment right after punctuation", () => {
    const kinds = (sql: string) => tokenize(sql, tables).map((t) => [t.kind, t.text]);
    expect(kinds("id,--the object")).toEqual([["column", "id"], ["punct", ","], ["comment", "--the object"]]);
    expect(kinds("(*)/* a */")).toEqual([["punct", "(*)"], ["comment", "/* a */"]]);
    expect(kinds("x =-1")).toEqual([["text", "x"], ["text", " "], ["punct", "=-"], ["number", "1"]]);
    expect(formatSql("SELECT id,--the object\n  name\nFROM entities"))
      .toBe("SELECT id,--the object\nname\nFROM entities;");
    const f = formatSql("SELECT count(*)--how many\n , type\nFROM entities");
    expect(f).toBe("SELECT count(*)--how many\n, type\nFROM entities;");
    expect(formatSql(f)).toBe(f);
  });
  it("suggests tables after FROM and the query's columns first", () => {
    expect(suggestions("SELECT * FROM ed", 16, tables).map((s) => s.text)).toEqual(["edges"]);
    const sql = "SELECT la FROM entities";
    expect(suggestions(sql, 9, tables)[0]).toMatchObject({ text: "last_used", kind: "column", detail: "entities" });
    expect(wordAt("SELECT typ", 10)).toEqual([7, 10, "typ"]);
    // A complete upper-case keyword is not completed ("DESC" is not "description").
    expect(suggestions("SELECT * FROM entities ORDER BY id DESC", 39, tables)).toEqual([]);
  });
  it("suggests without building a table's rows", () => {
    let built = 0;
    const lazy = (name: string, count?: number) => ({
      name, doc: "", count, built: false, columns: [{ name: `${name}_id`, type: "TEXT" }],
      get rows() { built++; return [[1], [2]]; },
    }) as unknown as Table;
    const big = [lazy("settings"), lazy("entities", 300_000), lazy("edges", 2_000_000)];
    expect(suggestions("S", 1, big).find((s) => s.text === "settings")).toEqual({ text: "settings", kind: "table" });
    expect(suggestions("SELECT * FROM e", 15, big)).toEqual([
      { text: "edges", kind: "table", detail: "2,000,000 rows" },
      { text: "entities", kind: "table", detail: "300,000 rows" },
    ]);
    expect(built).toBe(0);
    // a table already built says how many rows it has
    const done = { name: "labels", doc: "", columns: [], built: true, rows: [[1], [2], [3]] } as unknown as Table;
    expect(suggestions("SELECT * FROM la", 16, [done])).toEqual([{ text: "labels", kind: "table", detail: "3 rows" }]);
  });
  it("explains errors with a position and a close name", () => {
    const sql = "SELECT lastused\nFROM entities";
    expect(explainError("no such column: lastused", sql, tables)).toEqual({
      message: "no such column: lastused", line: 1, column: 8, suggestion: "last_used",
    });
    expect(explainError("no such table: entitys", "SELECT * FROM entitys", tables).suggestion).toBe("entities");
    expect(explainError("something else", "x", tables)).toEqual({ message: "something else" });
  });
  it("finds the JSON paths a query reads from settings", () => {
    expect(jsonPaths("SELECT json_extract(settings, '$.a.b'), json_extract(e.settings,'$.c') FROM entities e")).toEqual(["$.a.b", "$.c"]);
  });
});

describe("chart detection", () => {
  it("draws a label and a number as bars, dates as a line, other shapes not at all", () => {
    expect(chartSpec(["type", "n"], [["index", 3], ["macro", 9]])).toMatchObject({ kind: "bar", labelColumn: 0, valueColumn: 1 });
    const line = chartSpec(["day", "events"], [["2026-11-03", 5], ["2026-11-01", 1], ["2026-11-02", 2]]);
    expect(line?.kind).toBe("line");
    expect(line?.points.map((p) => p.label)).toEqual(["2026-11-01", "2026-11-02", "2026-11-03"]);
    expect(chartSpec(["a", "b"], [["x", "y"], ["z", "w"]])).toBeUndefined();
    expect(chartSpec(["a", "n"], [["x", 1]])).toBeUndefined();
  });
  it("does not draw 0/1 flags as bars, and joins text columns when labels repeat", () => {
    expect(chartSpec(["detection", "disabled"], [["a", 0], ["b", 1], ["c", 1]])).toBeUndefined();
    expect(chartSpec(["name", "disabled", "n"], [["a", 0, 5], ["b", 1, 7]])).toMatchObject({ valueColumn: 2 });
    const spec = chartSpec(["name", "instance", "size_mb"], [["main", "idx1", 3], ["main", "idx2", 4], ["web", "idx1", 1]])!;
    expect(spec.labelColumns).toEqual([0, 1]);
    expect(spec.points.map((p) => p.label)).toEqual(["main · idx1", "main · idx2", "web · idx1"]);
    expect(chartSpec(["type", "n"], [["index", 3], ["macro", 9]])?.labelColumns).toEqual([0]);
  });
  it("scales a line from 0, or from below its lowest value with a zero line", () => {
    expect(lineScale([1, 7, 3])).toEqual({ min: 0, max: 10, ticks: [0, 5, 10] });
    expect(lineScale([-30, 7, 3])).toEqual({ min: -50, max: 10, ticks: [-50, 0, 10] });
    expect(lineScale([-3, -1])).toEqual({ min: -5, max: 1, ticks: [-5, 0, 1] });
  });
});

describe("examples, history and saved queries", () => {
  it("gives every example a group and a description", () => {
    expect(EXAMPLES.filter((x) => !EXAMPLE_INFO[x.title]).map((x) => x.title)).toEqual([]);
  });
  it("keeps history and saved queries (in memory without browser storage)", () => {
    store.clearHistory();
    store.remember("SELECT 1", 1);
    store.remember("SELECT 2", 1);
    const h = store.remember("SELECT 1", 1);
    expect(h.map((x) => x.sql)).toEqual(["SELECT 1", "SELECT 2"]); // moved to the top, not duplicated
    expect(store.save("mine", "SELECT 3")).toHaveLength(1);
    expect(store.save("mine", "SELECT 4").map((x) => x.sql)).toEqual(["SELECT 4"]);
    expect(store.unsave("mine")).toEqual([]);
  });
});
