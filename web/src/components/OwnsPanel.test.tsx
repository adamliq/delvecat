// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { countWords, ownedBy } from "../lib/ownership";
import { OwnsPanel } from "./OwnsPanel";
import { UsedBy } from "./LineageTab";

const e = (type: Entity["type"], name: string, extra: Partial<Entity> = {}): Entity => ({
  id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra,
});
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }, { id: "j", name: "Test", kind: "splunkEnterprise" }],
  entities: [
    e("user", "alice"),
    e("user", "bob"),
    e("correlationSearch", "es/Brute force", { owner: "alice", app: "es", properties: { isScheduled: true, mitreAttack: ["T1110"] } }),
    e("savedSearch", "app/Nightly report", { owner: "alice", app: "app", properties: { isScheduled: true } }),
    e("savedSearch", "app/Old report", { owner: "alice", app: "app", disabled: true, properties: { isScheduled: true } }),
    e("savedSearch", "app/Ad hoc", { owner: "alice", app: "app", sharing: "user", properties: { isScheduled: false } }),
    e("dashboard", "app/Ops", { owner: "alice", app: "app", sharing: "app" }),
    e("authToken", "abc", { owner: "admin", properties: { user: "alice" } }),
    // Another stack's alice owns her own things.
    { ...e("savedSearch", "app/Elsewhere", { owner: "alice", app: "app", properties: { isScheduled: true } }), id: "j:savedSearch:app/Elsewhere", instance: "j" },
  ],
  edges: [],
};
const c = new Catalog(bundle);
const alice = c.byId.get("i:user:alice")!;

describe("what a user owns", () => {
  it("groups detections, scheduled searches and tokens first, and says what stops", () => {
    const groups = ownedBy(c, alice);
    expect(groups.map((g) => g.kind)).toEqual(["detection", "scheduled", "token", "other", "other"]);
    const items = groups.flatMap((g) => g.items);
    const stops = Object.fromEntries(items.map((i) => [i.entity.name, i.stops ?? ""]));
    expect(stops).toEqual({
      "es/Brute force": "Stops running (orphaned search)",
      "app/Nightly report": "Stops running (orphaned search)",
      "app/Old report": "",
      abc: "Stops working",
      "app/Ops": "",
      "app/Ad hoc": "Removed with the account (private)",
    });
    expect(ownedBy(c, c.byId.get("i:user:bob")!)).toEqual([]);
  });

  it("says counts in words", () => {
    expect(countWords([{ label: "detection", many: "detections", n: 2 }, { label: "token", many: "tokens", n: 1 }, { label: "x", many: "xs", n: 0 }]))
      .toBe("2 detections and 1 token");
  });

  it("shows an Owns section with a CSV, and Used by no longer says nothing depends on the user", () => {
    const html = renderToStaticMarkup(<MemoryRouter><OwnsPanel catalog={c} entity={alice} /></MemoryRouter>);
    expect(html).toContain("<h2>Owns</h2>");
    expect(html).toContain("1 detection, 1 scheduled search and 1 token would stop");
    expect(html).toContain("Download CSV");
    expect(renderToStaticMarkup(<MemoryRouter><OwnsPanel catalog={c} entity={c.byId.get("i:user:bob")!} /></MemoryRouter>)).toBe("");
  });

  it("Used by says the user owns objects instead of that nothing depends on it", async () => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    const el = document.createElement("div");
    const root = createRoot(el);
    await act(async () => { root.render(<MemoryRouter><UsedBy catalog={c} entity={alice} onShow={() => undefined} /></MemoryRouter>); });
    // The lineage index is built after the first draw.
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    expect(el.textContent).toContain("it owns 6 objects");
    expect(el.textContent).not.toContain("Nothing in the catalog depends");
    act(() => root.unmount());
  });
});
