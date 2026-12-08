import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { FilterBar, SELECT_MAX } from "./FilterBar";

const options = (n: number): [string, string][] => Array.from({ length: n }, (_, i) => [`u${i}`, `user${String(i).padStart(5, "0")}`]);
const bar = (n: number, value = "") =>
  renderToStaticMarkup(<FilterBar fields={[{ kind: "select", key: "owner", label: "Owner", value, options: options(n), allLabel: "Any owner", onChange: () => {} }]} />);

describe("FilterBar with very many choices", () => {
  it("keeps a select for a few hundred choices", () => {
    const h = bar(SELECT_MAX);
    expect(h).toContain("<select");
    expect(h.match(/<option/g)).toHaveLength(SELECT_MAX + 1);
  });
  it("offers a box that suggests the first 50 instead of 25,000 options", () => {
    const h = bar(25000);
    expect(h).not.toContain("<select");
    expect(h).toContain("Any owner (25,000): type to find");
    expect(h.match(/<option/g)).toHaveLength(50);
  });
  it("shows the chosen value's label, and a chip for it", () => {
    const h = bar(25000, "u42");
    expect(h).toContain('value="user00042"');
    expect(h).toContain("Owner: <b>user00042</b>");
  });
});
