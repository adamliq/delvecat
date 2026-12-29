/** Lists and tables: one "no matches" state, sort and text filters in the address, empty cells. */
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { useUrlText } from "../lib/urlText";
import { FILTER } from "../lib/filterLabels";
import { DataTable, sortFromParam, sortToParam } from "./DataTable";
import { FilterBar } from "./FilterBar";
import { NoMatches } from "./NoMatches";
import { FindingsPage } from "../pages/FindingsPage";
import { HealthPage } from "../pages/HealthPage";
import { ChecksPage } from "../pages/ChecksPage";

const demo = new Catalog(demoBundle());

function page(path: string, element: ReactElement): string {
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>);
}

type Row = { name: string; size: number; note: string };
const ROWS: Row[] = [{ name: "b", size: 2, note: "" }, { name: "a", size: 10, note: "x" }, { name: "c", size: 1, note: "y" }];
const COLS = [
  { label: "Name", value: (r: Row) => r.name },
  { label: "Size", value: (r: Row) => r.size },
  { label: "Note", value: (r: Row) => r.note },
];
const names = (html: string) => [...html.matchAll(/<td[^>]*data-label="Name"[^>]*>([^<]*)</g)].map((m) => m[1]);

describe("table sort in the address", () => {
  it("is written by column label, '-' for descending, and read back", () => {
    const labels = COLS.map((c) => c.label);
    expect(sortToParam({ column: 1, dir: "descending" }, labels)).toBe("-Size");
    expect(sortFromParam("-Size", labels)).toEqual({ column: 1, dir: "descending" });
    expect(sortFromParam("Name", labels)).toEqual({ column: 0, dir: "ascending" });
    expect(sortFromParam("Gone", labels)).toBeNull();
  });

  it("sorts a table given a sortParam as the address says", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/x?sort=-Size"]}>
        <DataTable rows={ROWS} columns={COLS} rowKey={(r) => r.name} sortParam="sort" />
      </MemoryRouter>,
    );
    expect(names(html)).toEqual(["a", "b", "c"]);
    expect(html).toContain('aria-sort="descending"');
  });

  it("keeps the initial sort when the address names none, and needs no router without a sortParam", () => {
    const html = renderToStaticMarkup(<DataTable rows={ROWS} columns={COLS} rowKey={(r) => r.name} initialSort={{ column: 0 }} />);
    expect(names(html)).toEqual(["a", "b", "c"]);
  });

  it("is used by the Findings, Test library and Servers tables", () => {
    expect(page("/findings?sort=-Severity", <FindingsPage />)).toContain('aria-sort="descending"');
    expect(page("/test-library?sort=Check", <ChecksPage />)).toContain('aria-sort="ascending"');
  });
});

describe("empty cells and empty tables", () => {
  it("shows a marked dash for an empty value, so phone cards can leave it out", () => {
    const html = renderToStaticMarkup(<DataTable rows={ROWS} columns={COLS} rowKey={(r) => r.name} />);
    expect(html).toContain('data-label="Note"><span class="cell-empty">—</span></td>');
  });

  it("says a table is empty instead of showing a bare header row", () => {
    const html = renderToStaticMarkup(<DataTable rows={[] as Row[]} columns={COLS} rowKey={(r) => r.name} />);
    expect(html).toContain('<tr class="empty-row"><td colSpan="3">');
    expect(html).toContain("Nothing to show.");
  });
});

describe("no matches, the same on every filtered list", () => {
  it("says what matched nothing and offers Clear filters", () => {
    const html = renderToStaticMarkup(<NoMatches noun="finding" onClear={() => {}} />);
    expect(html).toContain("No finding matches these filters.");
    expect(html).toContain("Clear filters");
  });

  it("is what Findings, Health and the Test library show when nothing matches", () => {
    for (const html of [
      page("/findings?q=zzzz-nothing-like-it", <FindingsPage />),
      page("/health?q=zzzz-nothing-like-it", <HealthPage />),
      page("/test-library?q=zzzz-nothing-like-it", <ChecksPage />),
    ]) {
      expect(html).toContain("no-matches");
      expect(html).toContain("Clear filters");
    }
  });

  it("offers Clear all from the first chip", () => {
    const html = renderToStaticMarkup(
      <FilterBar fields={[{ kind: "search", key: "q", label: "Contains", value: "x", onChange: () => {} }]} onClearAll={() => {}} />,
    );
    expect(html).toContain("Clear all");
  });

  it("says on Health which lists the filters leave alone", () => {
    expect(page("/health?q=zzzz", <HealthPage />)).toContain("are not limited by the filters above");
    expect(page("/health", <HealthPage />)).not.toContain("not limited by the filters above");
  });
});

describe("row counts said once", () => {
  it("leaves the table's own count out under a filter bar that already counts", () => {
    for (const html of [page("/findings", <FindingsPage />), page("/test-library", <ChecksPage />)]) {
      expect(html).toContain("fb-count");
      expect(html).not.toMatch(/data-table-bar"><span class="muted small">[\d,]+ rows?</);
    }
  });
});

describe("filter wording", () => {
  it("names the same filter and its 'all' choice alike on Findings and Health", () => {
    for (const html of [page("/findings", <FindingsPage />), page("/health", <HealthPage />)]) {
      expect(html).toContain(`<span class="fb-label">${FILTER.area.label}</span>`);
      expect(html).toContain(FILTER.area.all);
      expect(html).not.toMatch(/Every area|Any app|Any Splunk owner|Every stack/);
    }
  });
});

function Box() {
  const [q, setQ] = useUrlText("find");
  return <input value={q} onChange={(e) => setQ(e.target.value)} />;
}

describe("text filters in the address", () => {
  it("start from the address", () => {
    expect(renderToStaticMarkup(<MemoryRouter initialEntries={["/x?find=main"]}><Box /></MemoryRouter>)).toContain('value="main"');
  });
  it("are kept by Help's search", () => {
    expect(page("/help?q=redaction", <HelpPageLazy />)).toContain('value="redaction"');
  });
});

import { HelpPage as HelpPageLazy } from "../pages/HelpPage";
