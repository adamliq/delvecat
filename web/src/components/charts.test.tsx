import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { oldestMeasured } from "../lib/nav";
import type { Sankey } from "../lib/sankey";
import { ResponsiveDiagram } from "./ResponsiveDiagram";
import { SankeyChart } from "./SankeyChart";
import { placeLabels } from "./SchemaNetwork";

describe("Sankey (R-22)", () => {
  // Column 0 holds 100, column 1 only 10 of it: on one scale its bands are a tenth as tall.
  const flow: Sankey = {
    columns: ["From", "To"],
    nodes: [{ key: "0:a", label: "a", col: 0, value: 100 }, { key: "1:b", label: "b", col: 1, value: 10 }],
    links: [{ from: "0:a", to: "1:b", value: 10 }],
  };
  it("draws every column on one scale, and a band as wide at both ends", () => {
    const html = renderToStaticMarkup(<SankeyChart flow={flow} unit="events" />);
    const heights = [...html.matchAll(/<rect[^>]*height="([\d.]+)"/g)].map((m) => Number(m[1]));
    expect(heights[0] / heights[1]).toBeCloseTo(10, 0);
    const width = Number(/topo-flow-link[^>]*stroke-width="([\d.]+)"/.exec(html)?.[1]);
    expect(width).toBeCloseTo(heights[1], 0);
  });
  it("marks the estimated column", () => {
    const html = renderToStaticMarkup(<SankeyChart flow={flow} unit="events" estimatedFrom={1} />);
    expect(html).toContain("topo-flow-link estimated");
    expect(html).toContain("To (estimated)");
  });
});

describe("schema network labels (R-23)", () => {
  it("leaves a name off where there is no room", () => {
    const nodes = Array.from({ length: 12 }, (_, i) => ({ x: 100 + (i % 3), y: 100 + (i % 4), r: 4, kind: "st", label: `sourcetype_${i}` })) as Parameters<typeof placeLabels>[0];
    placeLabels(nodes);
    const labelled = nodes.filter((n) => n.labelAt).length;
    expect(labelled).toBeGreaterThan(0);
    expect(labelled).toBeLessThan(nodes.length);
  });
});

describe("freshness (R-27)", () => {
  const built = "2026-12-01T00:00:00Z";
  it("reports the oldest imported stack, a day or more before the build", () => {
    expect(oldestMeasured({ generatedAt: built, instances: [{ id: "a" }] })).toBeUndefined();
    const old = oldestMeasured({ generatedAt: built, instances: [
      { id: "a", imported: { at: "2026-11-30T12:00:00Z" } },
      { id: "b", name: "EMEA", imported: { at: "2026-11-28T00:00:00Z", sentAt: "2026-11-05T00:00:00Z" } },
    ] });
    expect(old).toEqual({ days: 26, at: "2026-11-05T00:00:00Z", stack: "EMEA" });
  });
});

describe("responsive diagram (R-25)", () => {
  it("draws the diagram until the box is measured", () => {
    const html = renderToStaticMarkup(<ResponsiveDiagram width={1100} fallback={<p>list</p>}><svg /></ResponsiveDiagram>);
    expect(html).toContain("<svg");
    expect(html).not.toContain("list");
  });
});
