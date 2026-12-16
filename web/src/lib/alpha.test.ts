import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { describe, expect, it } from "vitest";
import { FilterBar } from "../components/FilterBar";
import { alpha, byLabel, sortOptions } from "./alpha";

describe("alphabetical filter choices", () => {
  it("ignores case and puts numbers in number order", () => {
    expect(["beta", "Alpha", "app10", "app2"].sort(alpha)).toEqual(["Alpha", "app2", "app10", "beta"]);
    expect(byLabel([{ n: "zed" }, { n: "Ann" }], (x) => x.n).map((x) => x.n)).toEqual(["Ann", "zed"]);
  });
  it("keeps “No owner” and “(none)” after the named choices", () => {
    const labels = sortOptions([["(none)", "No owner"], ["b", "bob"], ["a", "Alice"], ["x", "(none)"]]).map(([, l]) => l);
    expect(labels.slice(0, 2)).toEqual(["Alice", "bob"]);
    expect(new Set(labels.slice(2))).toEqual(new Set(["No owner", "(none)"]));
  });
  it("sorts a filter bar's choices, unless the field is a scale", () => {
    const html = renderToStaticMarkup(createElement(FilterBar, { fields: [
      { kind: "select", key: "app", label: "App", value: "", options: [["z", "zeta"], ["a", "alpha"]], onChange: () => {} },
      { kind: "select", key: "sev", label: "Severity", value: "", ordered: true, options: [["c", "Critical"], ["w", "Warning"], ["i", "Info"]], onChange: () => {} },
    ] }));
    expect(html.indexOf(">alpha<")).toBeLessThan(html.indexOf(">zeta<"));
    expect(html.indexOf(">Critical<")).toBeLessThan(html.indexOf(">Info<"));
    expect(html.indexOf(">Warning<")).toBeLessThan(html.indexOf(">Info<"));
  });
});
