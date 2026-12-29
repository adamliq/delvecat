import { describe, expect, it } from "vitest";
import { cypherCsvRow } from "./cypher";
import { toCsv } from "./health";

describe("Cypher CSV export", () => {
  it("guards values that a spreadsheet would run as a formula", () => {
    const csv = toCsv([["name"], ...[["=HYPERLINK(\"http://x\",\"y\")"], ["+1"], ["safe, with comma"]].map(cypherCsvRow)]);
    expect(csv).toBe('"name"\n"\'=HYPERLINK(""http://x"",""y"")"\n"\'+1"\n"safe, with comma"\n');
  });

  it("writes lists joined and missing values empty", () => {
    expect(cypherCsvRow([["a", "b"], null, 3])).toEqual(["a; b", "", "3"]);
  });
});
