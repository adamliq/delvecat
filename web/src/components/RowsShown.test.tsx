import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { FIRST_ROWS, matchRows, ROW_STEP, RowsFind, RowsFoot, useRowsShown } from "./RowsShown";

/** A table of `n` names as the Build page draws it. */
function Table({ n }: { n: number }) {
  const names = Array.from({ length: n }, (_, i) => `Tenant ${i}`);
  const r = useRowsShown(names, (x) => x);
  return (
    <div>
      <RowsFind r={r} label="Find" placeholder="Find by name" />
      <ul>{r.shown.map((x) => <li key={x}>{x}</li>)}</ul>
      <RowsFoot r={r} noun="tenant names" />
    </div>
  );
}

describe("long tables of imports", () => {
  it("draws the first rows, says how many of how many, and offers more and a find box", () => {
    const html = renderToStaticMarkup(<Table n={18000} />);
    expect(html.match(/<li>/g)).toHaveLength(FIRST_ROWS);
    expect(html).toContain(`Showing ${FIRST_ROWS} of 18,000 tenant names.`);
    expect(html).toContain(`Show ${ROW_STEP} more`);
    expect(html).toContain('type="search"');
  });

  it("draws a short table whole, with neither", () => {
    const html = renderToStaticMarkup(<Table n={FIRST_ROWS} />);
    expect(html.match(/<li>/g)).toHaveLength(FIRST_ROWS);
    expect(html).not.toContain("Showing");
    expect(html).not.toContain('type="search"');
  });

  it("finds rows by any part of their text, in any case", () => {
    const rows = ["Contoso production", "Fabrikam", "contoso test"];
    expect(matchRows(rows, "  CONTOSO ", (x) => x)).toEqual(["Contoso production", "contoso test"]);
    expect(matchRows(rows, "", (x) => x)).toBe(rows);
    expect(matchRows(rows, "nothing", (x) => x)).toEqual([]);
  });
});
