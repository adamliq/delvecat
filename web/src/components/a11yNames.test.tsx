/** Accessibility of names and keyboard paths: charts said as summaries with a table and
 * keys, every table named, title-only words also in hidden text, aria-label only where a
 * role takes it, and one Tab stop per diagram. */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { seriesDays, seriesSummary, stepDay, trendWord } from "../lib/chartSummary";
import { gridMove, rovingMove, rovingStop } from "../lib/roving";
import { Catalog } from "../lib/catalog";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { topology } from "../lib/deploymentTopology";
import { Sparkline } from "./Sparkline";
import { StackedTrend } from "./SizeCharts";
import { DataTable } from "./DataTable";
import { Titled } from "./Titled";
import { StatTile } from "./StatTile";
import { MiddleText } from "./MiddleText";
import { DiffTable } from "./DiffTable";
import { AccessMatrix } from "./AccessMatrix";
import { TierDiagram } from "./DeploymentViews";

const html = (node: React.ReactElement) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);

/** Every .tsx file the app ships (tests left out). */
function sources(dir = join(__dirname, "..")): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return n === "generated" ? [] : sources(p);
    return p.endsWith(".tsx") && !/\.test\.tsx$/.test(p) ? [p] : [];
  });
}
/** Opening tags of these elements, attributes and all (JSX braces one level deep). */
const tags = (src: string, names: string) => [...src.matchAll(new RegExp(`<(${names})\\b((?:[^<>{}]|\\{(?:[^{}]|\\{[^{}]*\\})*\\})*)>`, "g"))];
const lineOf = (src: string, at: number) => src.slice(0, at).split("\n").length;

describe("charts in words (item 28)", () => {
  const counts = Array.from({ length: 30 }, (_, i) => 1000 + i * 40);
  it("sums a series up: days, latest, average, range and trend", () => {
    expect(seriesSummary([5, 10, 15], "2026-11-01")).toBe("3 days, 2026-11-01 to 2026-11-03: latest 15 events, average 10 a day, from 5 to 15, rising");
    expect(seriesSummary([7], "2026-11-01", "GB")).toBe("1 day, 2026-11-01: latest 7 GB, average 7 a day, every day 7");
    expect(trendWord([100, 100, 104, 98, 101, 100])).toBe("steady");
    expect(trendWord([100, 90, 50, 40])).toBe("falling");
    expect(seriesDays([1200, 3], "2026-11-30")).toBe("2026-11-30 1,200, 2026-12-01 3");
  });
  it("names a sparkline with a short summary, not every day", () => {
    const out = renderToStaticMarkup(<Sparkline series={{ start: "2026-11-01", counts }} label="Daily events for web" />);
    const name = /aria-label="([^"]*)"/.exec(out)![1];
    expect(name).toContain("Daily events for web: 30 days, 2026-11-01 to 2026-11-30: latest 2,160 events");
    expect(name).not.toContain("2026-11-15");
    expect(name.length).toBeLessThan(160);
    const listed = renderToStaticMarkup(<Sparkline series={{ start: "2026-11-01", counts }} label="x" listDays />);
    expect(listed).toContain("2026-11-15 1,560");
  });
  it("steps through the days with the arrow keys", () => {
    expect(stepDay("ArrowLeft", null, 10)).toBe(9);
    expect(stepDay("ArrowRight", null, 10)).toBe(9);
    expect(stepDay("ArrowLeft", 0, 10)).toBe(0);
    expect(stepDay("ArrowRight", 3, 10)).toBe(4);
    expect(stepDay("Home", 5, 10)).toBe(0);
    expect(stepDay("End", 5, 10)).toBe(9);
    expect(stepDay("PageUp", 9, 10)).toBe(2);
    expect(stepDay("Tab", 3, 10)).toBeUndefined();
  });
  it("gives the stacked trend a Tab stop, a live region and a table of every day", () => {
    const data = { start: "2026-11-01", days: 3, series: [{ id: "a", name: "web", counts: [1, 2, 3] }, { id: "b", name: "app", counts: [4, 5, 6] }] };
    const out = renderToStaticMarkup(<StackedTrend data={data} width={600} />);
    expect(out).toMatch(/<svg[^>]*tabindex="0"/);
    expect(out).toContain("arrow keys step through the days");
    expect(out).toContain('aria-live="polite"');
    expect(out).toContain("<summary class=\"small\">As a table</summary>");
    expect(out).toMatch(/<th scope="row">2026-11-03<\/th><td class="num">3<\/td><td class="num">6<\/td><td class="num">9<\/td>/);
  });
});

describe("visually hidden text, not aria-label on role-less elements (item 29)", () => {
  it("no span, div, p, code or inline element has an aria-label without a role", () => {
    const bad: string[] = [];
    for (const f of sources()) {
      const src = readFileSync(f, "utf8");
      for (const m of tags(src, "span|div|p|strong|em|b|i|small|code")) {
        if (/\baria-label=/.test(m[2]) && !/\brole=/.test(m[2])) bad.push(`${f.split("/src/")[1]}:${lineOf(src, m.index!)}`);
      }
    }
    expect(bad).toEqual([]);
  });
  it("a cut id is read whole from hidden text", () => {
    const id = `i:dataModelDataset:app/${"Long_Name.".repeat(20)}End`;
    const out = html(<MiddleText text={id} />);
    expect(out).toContain(`<span class="visually-hidden">${id}</span>`);
    expect(out).not.toContain("aria-label");
  });
});

describe("every table has a name (item 30)", () => {
  it("each <table> in the app has a caption, aria-label or aria-labelledby", () => {
    const bad: string[] = [];
    for (const f of sources()) {
      const src = readFileSync(f, "utf8");
      for (const m of tags(src, "table")) {
        const after = src.slice(m.index! + m[0].length, m.index! + m[0].length + 200);
        // DataTable's own table: named by its label prop or, failing that, the heading above it.
        const own = f.endsWith("DataTable.tsx");
        if (!own && !/aria-label(ledby)?=/.test(m[2]) && !/^\s*(\{[^<]*)?<caption/.test(after)) bad.push(`${f.split("/src/")[1]}:${lineOf(src, m.index!)}`);
      }
    }
    expect(bad).toEqual([]);
  });
  it("names the before-and-after table", () => {
    expect(renderToStaticMarkup(<DiffTable rows={[]} />)).toContain('<caption class="visually-hidden">Settings before and after the change</caption>');
    expect(renderToStaticMarkup(<DiffTable rows={[]} label="Latest change" />)).toContain(">Latest change</caption>");
  });
});

describe("words in a title also reach the keyboard and screen readers (item 47)", () => {
  it("a column's explanation describes its sort button", () => {
    const out = renderToStaticMarkup(<DataTable rows={[{ n: 1 }]} rowKey={(r) => String(r.n)} label="t"
      columns={[{ label: "Runs", title: "Runs in the last 7 days", value: (r: { n: number }) => r.n }, { label: "Plain", value: (r: { n: number }) => r.n, noSort: true, title: "Not sorted" }]} />);
    const id = /<button type="button" class="th-sort" aria-describedby="([^"]+)"/.exec(out)?.[1];
    expect(id).toBeTruthy();
    expect(out).toContain(`<span id="${id}">Runs in the last 7 days</span>`);
    const plain = /<th class="num" title="Not sorted" aria-describedby="([^"]+)">Plain<\/th>/.exec(out)?.[1];
    expect(out).toContain(`<span id="${plain}">Not sorted</span>`);
  });
  it("an exact time behind a relative one, and a plain tile's title, are in hidden text", () => {
    expect(renderToStaticMarkup(<Titled title="1 Dec 2026, 10:00">3 days ago</Titled>)).toBe('<span title="1 Dec 2026, 10:00">3 days ago<span class="visually-hidden"> (1 Dec 2026, 10:00)</span></span>');
    const tile = renderToStaticMarkup(<StatTile value="4" label="findings" title="Findings that match the filters" />);
    expect(tile).toContain('<span class="visually-hidden"> (Findings that match the filters)</span>');
  });
});

describe("one Tab stop per diagram, arrow keys within (item 48)", () => {
  const pts = [{ id: "a", x: 0, y: 0 }, { id: "b", x: 100, y: 0 }, { id: "c", x: 100, y: 100 }];
  it("keeps the last focused node as the Tab stop while it is drawn", () => {
    expect(rovingStop(["a", "b"], undefined)).toBe("a");
    expect(rovingStop(["a", "b"], "b")).toBe("b");
    expect(rovingStop(["a", "b"], "gone")).toBe("a");
    expect(rovingStop([], undefined)).toBeUndefined();
  });
  it("moves by arrow to the nearest node that way, Home and End to the ends", () => {
    expect(rovingMove("ArrowRight", "a", pts)).toBe("b");
    expect(rovingMove("ArrowDown", "b", pts)).toBe("c");
    expect(rovingMove("ArrowLeft", "a", pts)).toBeUndefined();
    expect(rovingMove("Home", "c", pts)).toBe("a");
    expect(rovingMove("End", "a", pts)).toBe("c");
    expect(rovingMove("x", "a", pts)).toBeUndefined();
  });
  it("moves within a grid, staying inside it", () => {
    expect(gridMove("ArrowRight", [0, 0], 3, 4)).toEqual([0, 1]);
    expect(gridMove("ArrowUp", [0, 2], 3, 4)).toEqual([0, 2]);
    expect(gridMove("ArrowDown", [2, 2], 3, 4)).toEqual([2, 2]);
    expect(gridMove("End", [1, 0], 3, 4)).toEqual([1, 3]);
    expect(gridMove("End", [1, 0], 3, 4, true)).toEqual([2, 3]);
    expect(gridMove("Home", [1, 2], 3, 4, true)).toEqual([0, 0]);
    expect(gridMove("ArrowDown", [9, 9], 3, 4)).toEqual([2, 3]);
    expect(gridMove("Enter", [0, 0], 3, 4)).toBeUndefined();
  });
  const catalog = new Catalog(demoBundle());
  it("the role by index matrix is one Tab stop of focusable cells", () => {
    const out = html(<AccessMatrix catalog={catalog} />);
    const cells = [...out.matchAll(/<td [^>]*class="access-cell[^"]*"[^>]*>/g)].map((m) => m[0]);
    expect(cells.length).toBeGreaterThan(1);
    expect(cells.filter((c) => c.includes('tabindex="0"'))).toHaveLength(1);
    expect(cells.every((c) => /tabindex="(0|-1)"/.test(c) && /data-cell="\d+-\d+"/.test(c))).toBe(true);
    expect(out).toContain("arrow keys move between the cells");
  });
  it("the deployment tier diagram is one Tab stop", () => {
    const servers = topology(catalog);
    expect(servers.length).toBeGreaterThan(1);
    const out = html(<TierDiagram servers={servers} open={() => {}} />);
    expect((out.match(/class="topo-diagram-node"[^>]*tabindex="0"/g) ?? []).length).toBe(1);
    expect((out.match(/class="topo-diagram-node"[^>]*tabindex="-1"/g) ?? []).length).toBe(servers.length - 1);
  });
});
