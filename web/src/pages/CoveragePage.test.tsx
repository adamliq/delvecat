// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { resetAttackCache } from "../lib/coverage";
import { CoveragePage } from "./CoveragePage";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
// Paths from the web folder: under jsdom the module's own URL is not a file URL.
const attack = JSON.parse(readFileSync(resolve("public/reference/attack-enterprise.json"), "utf8"));
const demo = new Catalog(demoBundle(pathToFileURL(resolve("public/catalog") + "/")));

async function mount(path: string) {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: true, status: 200, json: async () => attack })));
  resetAttackCache();
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  await act(async () => {
    root.render(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}><CoveragePage /></MemoryRouter></CatalogCtx.Provider>);
  });
  // The reference data arrives on a later tick.
  await act(async () => { await new Promise((r) => setTimeout(r, 0)); });
  return { el, unmount: () => act(() => root.unmount()) };
}

afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = ""; });

describe("Coverage page: technique drill-down and exports", () => {
  it("opens a technique in a side panel inside the app, with the MITRE link in it", async () => {
    const { el, unmount } = await mount("/coverage?show=all");
    const cell = el.querySelector<HTMLAnchorElement>('a.attack-cell[href*="cell=T1078"]');
    expect(cell).not.toBeNull();
    // In the app, not off to attack.mitre.org.
    expect(el.querySelector('a.attack-cell[href*="attack.mitre.org"]')).toBeNull();
    await act(async () => { cell!.click(); });
    const panel = el.querySelector(".technique-panel");
    expect(panel?.textContent).toContain("T1078");
    expect(panel?.textContent).toContain("Mapped detections");
    expect(panel?.querySelector('a[href="https://attack.mitre.org/techniques/T1078/"]')).not.toBeNull();
    // Escape closes it.
    await act(async () => { window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })); });
    expect(el.querySelector(".technique-panel")).toBeNull();
    unmount();
  });

  it("opens the panel for a technique a detection links to", async () => {
    const { el, unmount } = await mount("/coverage?technique=T1078");
    expect(el.querySelector(".technique-panel h2")?.textContent).toContain("T1078");
    unmount();
  });

  it("offers a Navigator layer and a CSV of every detection", async () => {
    const { el, unmount } = await mount("/coverage");
    const labels = [...el.querySelectorAll(".coverage-exports button")].map((b) => b.textContent);
    expect(labels).toEqual(["Download Navigator layer", "Download all detections (CSV)"]);
    // The summary's chips open the panel too.
    expect(el.querySelector('a.attack-chip[href*="cell="]')).not.toBeNull();
    unmount();
  });
});
