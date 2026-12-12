import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { chipsOf, FilterBar, type FilterField } from "./FilterBar";
import { StatTile } from "./StatTile";

const html = (n: React.ReactNode) => renderToStaticMarkup(<MemoryRouter>{n}</MemoryRouter>);

describe("StatTile (R-41)", () => {
  it("marks a tile that leads somewhere, and not a plain figure", () => {
    expect(html(<StatTile value="3" label="at risk" to="/search" />)).toMatch(/<a[^>]*class="[^"]*stat-action/);
    expect(html(<StatTile value="3" label="at risk" onClick={() => {}} />)).toMatch(/<button[^>]*class="[^"]*stat-action/);
    const plain = html(<StatTile value="3" label="on disk" />);
    expect(plain).toMatch(/^<div[^>]*class="[^"]*static/);
    expect(plain).not.toContain("stat-action");
  });
  it("says severity in a word or icon, not by colour alone", () => {
    const t = html(<StatTile value="4" of="19" label="objects" severity="critical" severityWord />);
    // The word is text screen readers read (an aria-label on a plain span is not read out).
    expect(t).not.toContain("aria-label=");
    expect(t).toContain("tile-critical");
    expect(t).toContain("/ 19");
    expect(t).toMatch(/×<\/span><span> Critical/);
    // In a word by default, on every page alike; an icon alone only when asked for.
    expect(html(<StatTile value="4" label="objects" severity="warning" />)).toMatch(/!<\/span><span> Warning<\/span>/);
    expect(html(<StatTile value="4" label="objects" severity="warning" severityWord={false} />)).toMatch(/<span class="visually-hidden"> Warning<\/span>/);
  });
  it("shows … while a value is worked out, with no severity or out-of yet", () => {
    const t = html(<StatTile value={undefined} of="9" label="detections can fire" severity="warning" />);
    expect(t).toContain("…");
    expect(t).not.toContain("/ 9");
    expect(t).not.toContain("stat-sev");
  });
  it("draws a trend only with two or more builds", () => {
    expect(html(<StatTile value="1" label="x" trend={[1]} />)).not.toContain("mini-trend");
    expect(html(<StatTile value="1" label="x" trend={[1, 2, 3]} />)).toContain("mini-trend");
  });
});

describe("FilterBar (R-43)", () => {
  const set = vi.fn();
  const fields: FilterField[] = [
    { kind: "search", key: "q", label: "Contains", value: " splunkd ", onChange: set },
    { kind: "select", key: "status", label: "Status", value: "critical", options: [["critical", "Critical"], ["warning", "Warning"]], onChange: set },
    { kind: "select", key: "app", label: "App", value: "", options: [["search", "search"]], onChange: set },
  ];
  it("makes a chip per filter in force, by its option's label, and removing one clears it", () => {
    const chips = chipsOf(fields);
    expect(chips.map((c) => `${c.label}: ${c.value}`)).toEqual(["Contains: splunkd", "Status: Critical"]);
    chips[1].onRemove();
    expect(set).toHaveBeenCalledWith("");
  });
  it("labels every control visibly, marks the chosen ones, counts, and offers Clear all", () => {
    const t = html(<FilterBar fields={fields} count={{ shown: 12, total: 23, noun: "finding", nouns: "findings" }} onClearAll={() => {}} />);
    expect(t).toContain('<span class="fb-label">Status</span>');
    expect(t).toContain('<span class="fb-label">App</span>');
    expect((t.match(/fb-field[^"]* on"/g) ?? []).length).toBe(2);
    expect(t).toContain("12 of 23 findings");
    expect(t).toContain("Clear all");
    expect(t).toContain('aria-label="Remove the filter Status: Critical"');
  });
  it("says nothing extra with no filter in force", () => {
    const t = html(<FilterBar fields={fields.map((f) => (f.kind === "custom" ? f : { ...f, value: "" }))} onClearAll={() => {}} />);
    expect(t).not.toContain("fb-chip");
    expect(t).not.toContain("Clear all");
  });
});
