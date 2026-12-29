// @vitest-environment jsdom
/** Review fixes on Coverage and Home in the demo: the "ready once enabled" tile keeps the stack
 * and jumps again when clicked twice, gained cells say so in text, the ?at= jumps, and Home's
 * automation gap tile (worked out on small catalogs, linked on large ones). */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { resetAttackCache } from "../lib/coverage";
import { CoveragePage } from "./CoveragePage";
import { Home } from "./Home";

const limit = vi.hoisted(() => ({ max: 1500 }));
vi.mock("../lib/automationGap", async (orig) => {
  const actual = await orig<typeof import("../lib/automationGap")>();
  return { ...actual, get HOME_GAP_MAX() { return limit.max; } };
});

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const attack = JSON.parse(readFileSync(resolve("public/reference/attack-enterprise.json"), "utf8"));
const demo = new Catalog(demoBundle(pathToFileURL(resolve("public/catalog") + "/")));

const where = { search: "" };
function Probe() {
  where.search = useLocation().search;
  return null;
}

async function mount(node: React.ReactNode, path = "/") {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: true, status: 200, json: async () => attack })));
  resetAttackCache();
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  await act(async () => {
    root.render(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{node}<Probe /></MemoryRouter></CatalogCtx.Provider>);
  });
  for (let i = 0; i < 8; i++) await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  return { el, unmount: () => act(() => root.unmount()) };
}

const scrolls = () => (Element.prototype.scrollIntoView as unknown as { mock: { contexts: Element[] } }).mock.contexts;

afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = ""; limit.max = 1500; });

describe("Coverage review fixes", () => {
  it("keeps the stack when the ready once enabled tile is clicked, and jumps again on a second click", async () => {
    Element.prototype.scrollIntoView = vi.fn();
    const { el, unmount } = await mount(<CoveragePage />, "/coverage?stack=acme");
    const tile = [...el.querySelectorAll<HTMLButtonElement>("button.stat-tile")].find((b) => b.textContent?.includes("ready once enabled"))!;
    expect(tile).toBeTruthy();
    await act(async () => { tile.click(); });
    for (let i = 0; i < 3; i++) await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
    const params = new URLSearchParams(where.search);
    expect(params.get("stack")).toBe("acme");
    expect(params.get("at")).toBe("enable");
    const enable = el.querySelector("#cov-enable-next")!;
    const before = scrolls().filter((x) => x === enable).length;
    expect(before).toBeGreaterThan(0);
    await act(async () => { tile.click(); });
    expect(scrolls().filter((x) => x === enable).length).toBe(before + 1);
    unmount();
  });

  it("marks gained cells with a + and words for screen readers", async () => {
    const { el, unmount } = await mount(<CoveragePage />, "/coverage?stack=acme&show=all&gain=1");
    const cell = el.querySelector(".attack-cell.cell-gain")!;
    expect(cell.querySelector(".attack-gain")?.textContent).toContain("+");
    expect(cell.querySelector(".attack-gain .visually-hidden")?.textContent).toContain("Covered once the ready ones are enabled");
    unmount();
  });

  it.each([["automation", "cov-automation"], ["stories", "cov-stories"], ["enable", "cov-enable-next"]])("jumps to the section ?at=%s names", async (at, target) => {
    Element.prototype.scrollIntoView = vi.fn();
    const { el, unmount } = await mount(<CoveragePage />, `/coverage?stack=acme&at=${at}`);
    expect(scrolls()).toContain(el.querySelector(`#${target}`));
    unmount();
  });
});

describe("Home automation gap tile", () => {
  it("counts the gap on a small catalog and links to it", async () => {
    const { el, unmount } = await mount(<Home />);
    const tile = [...el.querySelectorAll<HTMLAnchorElement>("a")].find((a) => a.textContent?.includes("detections with no automated response"))!;
    expect(tile).toBeTruthy();
    expect(tile.getAttribute("href")).toBe("/coverage?at=automation");
    expect(tile.textContent).toMatch(/\d/);
    unmount();
  });

  it("leaves it to Coverage on a large catalog", async () => {
    limit.max = 0;
    const { el, unmount } = await mount(<Home />);
    const tile = [...el.querySelectorAll<HTMLAnchorElement>("a")].find((a) => a.textContent?.includes("detections with no automated response"))!;
    expect(tile.textContent).toContain("worked out on the Coverage page");
    unmount();
  });
});
