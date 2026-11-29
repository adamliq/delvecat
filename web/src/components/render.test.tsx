import { describe, expect, it } from "vitest";
import { isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { relationGroups } from "../lib/relations";
import { GovernancePage } from "../pages/GovernancePage";
import { CompareMany } from "./CompareMany";
import type { Column } from "./DataTable";
import { ErrorBoundary, PageError } from "./ErrorBoundary";
import { RelationGraph } from "./RelationGraph";
import { nextRunLabel } from "./SchedulePanel";
import { chartSpec, hoveredPoint } from "./SqlChart";

const demo = new Catalog(demoBundle());

/** Every element in a tree of elements (as a component returns it, not rendered further). */
function elements(node: ReactNode): ReactElement[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement(node)) return [];
  const props = node.props as { children?: ReactNode };
  return [node, ...elements(props.children)];
}

function page(path: string, element: ReactElement, catalog = demo): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

describe("pages that used to fail to render", () => {
  it("Governance: a ?user= that is not in this catalog says so", () => {
    const html = page("/governance?user=acme%3Auser%3Agone", <GovernancePage />);
    expect(html).toContain("is not in this catalog");
    expect(html).toContain("acme:user:gone (not in this catalog)</option>");
  });

  it("Governance: a user in the catalog still reaches its data stores", () => {
    const user = demo.entities.find((e) => e.type === "user" && e.name === "admin")!;
    const html = page(`/governance?user=${encodeURIComponent(user.id)}`, <GovernancePage />);
    expect(html).toMatch(/admin<\/option>|>admin</);
    expect(html).toMatch(/reaches \d+ of these data stores/);
  });

  it("the SQL chart's hovered point is dropped when the chart has fewer points", () => {
    const spec = chartSpec(["type", "n"], [["index", 3], ["macro", 9]])!;
    expect(hoveredPoint(spec, 1)).toEqual({ label: "macro", value: 9 });
    expect(hoveredPoint(spec, 5)).toBeUndefined();
    expect(hoveredPoint(spec, null)).toBeUndefined();
  });
});

describe("a page that fails to render", () => {
  it("shows what failed and ways on, instead of a blank page", () => {
    const html = renderToStaticMarkup(<PageError error={new Error("Cannot read properties of undefined (reading 'label')")} />);
    expect(html).toContain("This page could not be shown");
    expect(html).toContain("reading &#x27;label&#x27;");
    expect(html).toContain(">Go back</button>");
    expect(html).toContain(">Reload</button>");
    // The whole app (outside the router): only ways on that render it again.
    const whole = renderToStaticMarkup(<PageError error={new Error("x")} whole />);
    expect(whole).toContain("Licoryx Delvecat could not be shown");
    expect(whole).not.toContain("Go back");
    expect(whole).toContain(">Open the home page</button>");
  });

  it("catches the error, and tries again on another page", () => {
    const failed = { error: null, resetKeys: ["k1"], ...ErrorBoundary.getDerivedStateFromError(new Error("x")) };
    expect(failed.error).toBeInstanceOf(Error);
    // The same page: the error stays.
    expect(ErrorBoundary.getDerivedStateFromProps({ children: null, resetKeys: ["k1"] }, failed)).toBeNull();
    // Another page: rendered again.
    expect(ErrorBoundary.getDerivedStateFromProps({ children: null, resetKeys: ["k2"] }, failed)).toEqual({ error: null, resetKeys: ["k2"] });
  });
});

describe("one object twice on a side of the relationship graph", () => {
  it("has a node of its own in each group (keys do not repeat)", () => {
    const lookup = demo.entities.find((e) => e.name === "threat_hosts_lookup")!;
    const groups = relationGroups(demo, lookup.id);
    const tree = RelationGraph({ catalog: demo, entity: lookup, groups, onShowList: () => undefined });
    const links = elements(tree).filter((e) => (e.props as { className?: string }).className === "lineage-node");
    const keys = links.map((e) => e.key);
    expect(keys.length).toBe(groups.reduce((n, g) => n + Math.min(8, g.entities.length), 0));
    expect(new Set(keys).size).toBe(keys.length);
  });
});

describe("comparing same-named sourcetypes of two stacks", () => {
  it("tells their columns apart by stack", () => {
    const st = (instance: string): Entity => ({ id: `${instance}:sourcetype:fw`, type: "sourcetype", name: "fw", product: "splunk", instance });
    const bundle: CatalogBundle = {
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "east", name: "East", kind: "splunkEnterprise" }, { id: "west", name: "West", kind: "splunkEnterprise" }],
      entities: [st("east"), st("west")],
      edges: [],
    };
    const tree = CompareMany({ catalog: new Catalog(bundle), ids: ["east:sourcetype:fw", "west:sourcetype:fw"], onRemove: () => undefined });
    const table = elements(tree).find((e) => (e.props as { csvName?: string }).csvName === "delvecat-compare.csv")!;
    const labels = (table.props as { columns: Column<unknown>[] }).columns.map((c) => c.label);
    expect(labels).toEqual(["Field", "In", "fw (East)", "fw (West)"]);
  });
});

describe("the schedule's next run", () => {
  it("shows Splunk's text when it does not read as a date, never Invalid Date", () => {
    expect(nextRunLabel("2026-11-29 02:17:00 CET")).toBe("2026-11-29 02:17:00 CET");
    expect(nextRunLabel("2026-11-29T01:17:00Z")).toBe(new Date("2026-11-29T01:17:00Z").toLocaleString());
  });
});
