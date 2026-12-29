// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { domainFollowId, follow, isFollowed, markSeen, productFollowId, resetFollowForTests } from "../lib/follow";
import { FollowButton } from "./FollowButton";
import { FollowedPanel } from "./FollowedPanel";
import { CommandPalette, paletteFollowRow } from "./NavParts";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ent = (id: string, extra: Record<string, unknown> = {}) => {
  const [instance, type, ...rest] = id.split(":");
  return { id, type, name: rest.join(":"), instance, product: "splunk", ...extra };
};
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-04T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "Stack", kind: "splunkEnterprise" }],
  entities: [ent("s:index:web", { annotations: { domain: "Web" } }), ent("s:macro:m"), ent("s:macro:recent")],
  edges: [],
  domains: [{ name: "Web" }],
  dataProducts: [{ name: "Web analytics", assets: ["s:index:web"] }],
} as unknown as CatalogBundle;
const cat = new Catalog(bundle);

let host: HTMLDivElement;
let root: Root;
beforeEach(() => {
  localStorage.clear();
  resetFollowForTests();
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});
afterEach(() => {
  act(() => root.unmount());
  host.remove();
  localStorage.clear();
  resetFollowForTests();
});

function withCatalog(el: React.ReactNode) {
  const state = { status: "ready" as const, catalog: cat, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return <CatalogCtx.Provider value={ctx}><MemoryRouter>{el}</MemoryRouter></CatalogCtx.Provider>;
}

describe("Ctrl K palette, followed rows", () => {
  it("drops followed domains, products and objects no longer in the catalog", () => {
    expect(paletteFollowRow(domainFollowId("Web"), cat)).toMatchObject({ kind: "Followed · Domain", label: "Web", to: "/domains/Web" });
    expect(paletteFollowRow(productFollowId("Web analytics"), cat)?.kind).toBe("Followed · Data product");
    expect(paletteFollowRow(domainFollowId("Gone"), cat)).toBeUndefined();
    expect(paletteFollowRow(productFollowId("Gone"), cat)).toBeUndefined();
    expect(paletteFollowRow("s:macro:gone", cat)).toBeUndefined();
    expect(paletteFollowRow("s:macro:m", cat)).toMatchObject({ kind: "Followed · Macro", label: "m" });
  });
  it("lists followed items before the objects viewed last", () => {
    localStorage.setItem("delvecat.recent", JSON.stringify(["s:macro:recent", "s:macro:m"]));
    follow("s:macro:m", cat);
    follow(domainFollowId("Web"), cat);
    follow(domainFollowId("Gone"), cat);
    act(() => root.render(withCatalog(<CommandPalette open setOpen={() => undefined} byId={cat.byId} catalog={cat} />)));
    const kinds = [...host.querySelectorAll('[role="option"]')].map((o) => o.textContent ?? "");
    const at = (s: string) => kinds.findIndex((k) => k.includes(s));
    expect(at("Followed · Macro")).toBeGreaterThan(-1);
    expect(at("Followed · Domain")).toBeGreaterThan(-1);
    expect(kinds.some((k) => k.includes("Gone"))).toBe(false);
    // The recent macro comes after the followed rows; the followed one is not listed twice.
    expect(at("recent")).toBeGreaterThan(at("Followed · Domain"));
    expect(kinds.filter((k) => /\bm\b/.test(k) && !k.includes("recent"))).toHaveLength(1);
  });
});

describe("Follow button", () => {
  it("toggles following and says so with aria-pressed", () => {
    act(() => root.render(withCatalog(<FollowButton id={domainFollowId("Web")} what="domain" />)));
    const b = host.querySelector("button")!;
    expect(b.getAttribute("aria-pressed")).toBe("false");
    act(() => b.click());
    expect(isFollowed(domainFollowId("Web"))).toBe(true);
    expect(b.getAttribute("aria-pressed")).toBe("true");
    expect(b.textContent).toBe("Following");
    act(() => b.click());
    expect(b.getAttribute("aria-pressed")).toBe("false");
  });
});

describe("Followed panel", () => {
  it("names the item on Mark as seen and imports through a real button", () => {
    follow("s:macro:m", cat);
    follow(domainFollowId("Web"), cat);
    localStorage.setItem("delvecat.follow.seen", JSON.stringify({ "s:macro:m": { at: "2026-11-01T00:00:00Z" }, "@domain:Web": { at: "2026-11-01T00:00:00Z", findings: ["s:index:web|fixed"] } }));
    act(() => root.render(withCatalog(<FollowedPanel catalog={cat} />)));
    const buttons = [...host.querySelectorAll("button")].map((b) => b.textContent);
    expect(buttons).toContain("Mark as seen Web");
    expect(buttons).toContain("Import follow list");
    const input = host.querySelector<HTMLInputElement>('input[type="file"]')!;
    expect(input.tabIndex).toBe(-1);
    expect(host.textContent).toContain("Since you followed it");
    act(() => markSeen(cat));
    expect(host.textContent).not.toContain("Findings gone");
  });
});
