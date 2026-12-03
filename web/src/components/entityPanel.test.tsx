/**
 * The object page's tab panel, from EntityPage called directly with React's hooks stubbed
 * (as in structure.test.tsx): element keys, which rendering to HTML does not show.
 */
import { describe, expect, it, vi } from "vitest";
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
    useSyncExternalStore: (_s: unknown, get: () => unknown) => get(),
  };
});

const nav = vi.hoisted(() => ({ path: { id: "" }, search: "", catalog: null as unknown }));

vi.mock("react-router-dom", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-router-dom")>()),
  useParams: () => nav.path,
  useSearchParams: () => [new URLSearchParams(nav.search), () => undefined],
  useLocation: () => ({ pathname: `/entity/${nav.path.id}`, search: nav.search, hash: "", state: null, key: "k" }),
}));

vi.mock("../lib/CatalogContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/CatalogContext")>()),
  useCatalog: () => ({ status: "ready", catalog: nav.catalog, search: {}, origin: "test" }),
}));

const { Catalog } = await import("../lib/catalog");
const { demoBundle } = await import("../lib/demoCatalog.testutil");
const { EntityPage } = await import("../pages/EntityPage");

function elements(node: ReactNode): ReactElement[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement(node)) return [];
  return [node, ...elements((node.props as { children?: ReactNode }).children)];
}

describe("an object's tab panel", () => {
  it("is keyed by the object, so what was opened (Show all) does not carry over to the next one", () => {
    vi.stubGlobal("window", { location: { href: "http://localhost/" } });
    const demo = new Catalog(demoBundle());
    nav.catalog = demo;
    for (const e of demo.entities.filter((x) => x.type === "index").slice(0, 2)) {
      nav.path = { id: e.id };
      nav.search = "tab=relationships&view=list";
      const panel = elements(EntityPage()).find((x) => (x.props as { role?: string }).role === "tabpanel");
      expect(panel?.key).toBe(e.id);
    }
  });
});
