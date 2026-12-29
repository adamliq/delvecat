// @vitest-environment jsdom
/** The demo catalog's detection planning: Enable next, By analytic story and Automation gap on
 * Coverage, the Tuning block on a detection, story badges and playbook suggestions. */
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
import { DetectionExtras } from "../components/DetectionExtras";
import { StoryDetections } from "../components/StoryDetections";
import { CoveragePage } from "./CoveragePage";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const attack = JSON.parse(readFileSync(resolve("public/reference/attack-enterprise.json"), "utf8"));
const demo = new Catalog(demoBundle(pathToFileURL(resolve("public/catalog") + "/")));
const byName = (type: string, name: string, instance = "acme") => demo.entities.find((e) => e.type === type && e.name === name && e.instance === instance)!;

async function mount(node: React.ReactNode, path = "/") {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: true, status: 200, json: async () => attack })));
  resetAttackCache();
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  await act(async () => {
    root.render(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{node}</MemoryRouter></CatalogCtx.Provider>);
  });
  // The reference data and the sliced chain walk finish on later ticks.
  for (let i = 0; i < 5; i++) await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  return { el, unmount: () => act(() => root.unmount()) };
}

afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = ""; });

describe("detection planning in the demo", () => {
  it("lists the detections to enable next, readiness by story and the automation gap on Coverage", async () => {
    const { el, unmount } = await mount(<CoveragePage />, "/coverage?stack=acme");
    const enable = el.querySelector("#cov-enable-next")!;
    expect(enable.textContent).toContain("ESCU - Windows User Added To Admin Group");
    expect(enable.textContent).toContain("Collect Windows Security event logs");
    expect(enable.textContent).toContain("T1098");
    const stories = el.querySelector("#cov-stories")!;
    expect(stories.textContent).toContain("Windows Persistence Techniques");
    expect(stories.textContent).toContain("Credential Access via Brute Force");
    const gap = el.querySelector("#cov-automation")!;
    expect(gap.textContent).toContain("ESCU - Admin Logon Outside Hours");
    // Brute Force goes to SOAR (sendtophantom): automated, so not in the gap.
    expect(gap.textContent).not.toContain("Brute Force Access Behavior Detected");
    unmount();
  });

  it("previews on the matrix what enabling the ready ones would cover", async () => {
    const { el, unmount } = await mount(<CoveragePage />, "/coverage?stack=acme&show=all&gain=1");
    expect(el.querySelector(".attack-cell.cell-gain")).not.toBeNull();
    expect(el.querySelector(".legend")?.textContent).toContain("ready ones are enabled");
    unmount();
  });

  it("shows a detection's Tuning block", async () => {
    const brute = byName("correlationSearch", "ESCU - Brute Force Access Behavior Detected");
    const { el, unmount } = await mount(<DetectionExtras catalog={demo} entity={brute} />);
    const t = el.querySelector(".tuning-panel")!;
    expect(t.textContent).toContain("brute_force_access_behavior_detected_filter");
    expect(t.textContent).toContain("Tuned");
    expect(t.textContent).toContain("Mute brute force");
    unmount();
    const dropper = byName("correlationSearch", "ESCU - Windows Service Created");
    const d = await mount(<DetectionExtras catalog={demo} entity={dropper} />);
    expect(d.el.textContent).toContain("Excludes everything");
    d.unmount();
  });

  it("gives each detection of a story its state", async () => {
    const story = byName("analyticStory", "Windows Persistence Techniques");
    const { el, unmount } = await mount(<StoryDetections catalog={demo} story={story} />);
    expect(el.textContent).toContain("Ready once enabled");
    expect(el.textContent).toContain("ESCU - Windows Scheduled Task Created");
    expect(el.textContent).toContain("Enable the ready ones");
    unmount();
  });

  it("suggests on a playbook page detections that could route to it", async () => {
    const pb = demo.entities.find((e) => e.type === "soarPlaybook" && e.name === "brute_force_response")!;
    const { el, unmount } = await mount(<DetectionExtras catalog={demo} entity={pb} />);
    expect(el.textContent).toContain("Detections that could route here");
    expect(el.textContent).toContain("ESCU - Admin Logon Outside Hours");
    unmount();
  });
});
