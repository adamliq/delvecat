import { describe, expect, it } from "vitest";
import { csvColumns, sortRows, type Column } from "./DataTable";

interface Row { sev: "critical" | "warning"; secs: number; flag: boolean }
const cols: Column<Row>[] = [
  // Sorted on a rank, exported as the word the cell shows.
  { label: "Severity", value: (r) => (r.sev === "critical" ? 0 : 1), csv: (r) => (r.sev === "critical" ? "Critical" : "Warning") },
  { label: "Time", csvLabel: "Time (s)", value: (r) => r.secs },
  { label: "Flag", value: (r) => r.flag },
  { label: "Graph", noCsv: true, value: () => "" },
];

describe("csvColumns", () => {
  it("writes the csv value when given, the csv label, and leaves noCsv columns out", () => {
    const csv = csvColumns(cols);
    expect(csv.header).toEqual(["Severity", "Time (s)", "Flag"]);
    expect(csv.row({ sev: "critical", secs: 16, flag: true })).toEqual(["Critical", 16, "yes"]);
    expect(csv.row({ sev: "warning", secs: 2, flag: false })).toEqual(["Warning", 2, "no"]);
  });
  it("still sorts on the value, not the csv text", () => {
    const rows: Row[] = [{ sev: "warning", secs: 1, flag: false }, { sev: "critical", secs: 2, flag: false }];
    expect(sortRows(rows, cols[0], "ascending").map((r) => r.sev)).toEqual(["critical", "warning"]);
  });
  it("sorts a severity rank both ways with rows that have none last (Search table Health)", () => {
    const rank: Record<string, number> = { critical: 0, warning: 1, ok: 2 };
    const rows = ["ok", undefined, "critical", "warning"];
    const health: Column<string | undefined> = { label: "Health", value: (s) => (s ? rank[s] : undefined) };
    expect(sortRows(rows, health, "ascending")).toEqual(["critical", "warning", "ok", undefined]);
    expect(sortRows(rows, health, "descending")).toEqual(["ok", "warning", "critical", undefined]);
  });
});
