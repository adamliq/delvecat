/**
 * What some components return, called directly with React's hooks stubbed: element keys and
 * navigation options, which rendering to HTML does not show.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { isValidElement, type ReactElement, type ReactNode } from "react";

vi.mock("react", async (importOriginal) => {
  const React = await importOriginal<typeof import("react")>();
  return {
    ...React,
    useState: (init: unknown) => [typeof init === "function" ? (init as () => unknown)() : init, () => undefined],
    useEffect: () => undefined,
    useMemo: (f: () => unknown) => f(),
    useRef: (current: unknown) => ({ current }),
    useCallback: (f: unknown) => f,
    useId: () => "id",
    useSyncExternalStore: (_s: unknown, get: () => unknown) => get(),
  };
});

const nav = vi.hoisted(() => ({
  path: { id: "" },
  search: "",
  state: null as unknown,
  setSearchParams: (() => undefined) as (...args: unknown[]) => void,
  catalog: null as unknown,
}));

vi.mock("react-router-dom", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-router-dom")>()),
  useParams: () => nav.path,
  useSearchParams: () => [new URLSearchParams(nav.search), nav.setSearchParams],
  useLocation: () => ({ pathname: `/entity/${nav.path.id}`, search: nav.search, hash: "", state: nav.state, key: "k" }),
}));

vi.mock("../lib/CatalogContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/CatalogContext")>()),
  useCatalog: () => ({ status: "ready", catalog: nav.catalog, search: {}, origin: "test" }),
}));

const { Catalog } = await import("../lib/catalog");
const { demoBundle } = await import("../lib/demoCatalog.testutil");
const { DataTable } = await import("./DataTable");
const { SchemaTab } = await import("./SchemaTab");
const { EntityPage } = await import("../pages/EntityPage");

function elements(node: ReactNode): ReactElement[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement(node)) return [];
  return [node, ...elements((node.props as { children?: ReactNode }).children)];
}
const ofType = (tree: ReactNode, type: string) => elements(tree).filter((e) => e.type === type);

describe("tables whose column labels repeat", () => {
  it("key their cells by position", () => {
    // SELECT a.name AS name, b.name AS name, e.type ...
    // DataTable hands a table without a sortParam to its inner table: call that one too.
    const outer = DataTable<string[]>({
      rows: [["a", "b", "reads"]],
      rowKey: (r) => r.join(),
      columns: [0, 1, 2].map((j) => ({ label: j < 2 ? "name" : "type", value: (r: string[]) => r[j] })),
    }) as ReactElement;
    const tree = (outer.type as (p: unknown) => ReactNode)(outer.props);
    const heads = ofType(tree, "th").map((e) => e.key);
    const cells = ofType(tree, "td").map((e) => e.key);
    expect(new Set(heads).size).toBe(3);
    expect(new Set(cells).size).toBe(3);
  });
});

describe("an object's page", () => {
  const demo = new Catalog(demoBundle());
  const fw = demo.entities.find((e) => e.type === "sourcetype" && e.name === "acme:fw")!;
  let calls: unknown[][];
  beforeEach(() => {
    vi.stubGlobal("window", { location: { href: `http://localhost/#/entity/${fw.id}` } });
    calls = [];
    nav.catalog = demo;
    nav.path = { id: fw.id };
    nav.search = "tab=fields";
    nav.state = { from: "/search?q=fw" };
    nav.setSearchParams = (...args) => void calls.push(args);
  });

  it("gives each sourcetype's Fields tab its own state (its filter starts afresh)", () => {
    const tab = elements(EntityPage()).find((e) => e.type === SchemaTab);
    expect(tab?.key).toBe(fw.id);
  });

  it("keeps the way back to the results when a tab or view is chosen", () => {
    const tree = EntityPage();
    expect(elements(tree).some((e) => e.props && (e.props as { to?: string }).to === "/search?q=fw")).toBe(true);
    const relationships = ofType(tree, "button").find((e) => String((e.props as { children?: unknown }).children).startsWith("Relationships"))!;
    (relationships.props as { onClick: () => void }).onClick();
    expect(calls).toHaveLength(1);
    expect(String(calls[0][0])).toBe("tab=relationships");
    // A new history entry (back returns to the overview), still carrying the way back.
    expect(calls[0][1]).toEqual({ replace: false, state: { from: "/search?q=fw" } });
  });
});
