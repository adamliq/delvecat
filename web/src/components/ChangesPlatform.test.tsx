// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { combineChanges, buildChanges } from "../lib/changes";
import { ChangesPlatform } from "./ChangesPlatform";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const clients = Array.from({ length: 250 }, (_, i) => ({ id: `s:deploymentClient:G${i}`, type: "deploymentClient", name: `G${i}`, displayName: `web-${i}`, serverClasses: ["web"] }));
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-03T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "Stack", kind: "splunkEnterprise" }],
  entities: [], edges: [],
  changes: { previousGeneratedAt: "2026-11-02T00:00:00Z", added: [], modified: [], details: {}, removed: clients },
} as unknown as CatalogBundle;
const cat = new Catalog(bundle);
const range = combineChanges(buildChanges(cat), 0, 1)!;

const host = document.createElement("div");
document.body.appendChild(host);
const root = createRoot(host);
afterEach(() => { window.dispatchEvent(new Event("afterprint")); });

describe("change window report", () => {
  it("lists 200 machines on screen and every one when printed, and says when the range is not the latest", () => {
    act(() => root.render(<MemoryRouter><ChangesPlatform catalog={cat} changes={range} title="t" latest={false} /></MemoryRouter>));
    expect(host.textContent).toContain("and 50 more (in the CSV)");
    expect(host.textContent).toContain("ends before the latest build");
    act(() => { window.dispatchEvent(new Event("beforeprint")); });
    expect(host.textContent).not.toContain("more (in the CSV)");
    expect(host.textContent).toContain("web-249");
    act(() => root.unmount());
  });
});
