/** Health, Findings, Build parts and Governance: what each page says agrees with what it links to. */
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { filterFindings, NO_OWNER, type Finding } from "../lib/findings";
import { filterItems, NONE, withThisBuild, type Item } from "../lib/healthView";
import { BuildPartsLibrary } from "../components/BuildPartsLibrary";
import { GovernancePage } from "./GovernancePage";
import manifest from "../generated/buildParts.json";

function page(path: string, element: ReactElement, catalog: Catalog): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

const ent = (id: string, extra: Partial<Entity> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", ...extra } as Entity;
};
const bundleOf = (instances: CatalogBundle["instances"], entities: Entity[], extra: Partial<CatalogBundle> = {}) => ({
  schemaVersion: "0.2.0", generatedAt: "2026-11-29T00:00:00Z", generator: { name: "t", version: "0" },
  instances, entities, edges: [], ...extra,
}) as unknown as CatalogBundle;

const item = (entity: Entity, status: "critical" | "warning", check = "freshness"): Item =>
  ({ entity, check, status, message: `${check} here`, section: "data", isNew: false, handled: false }) as Item;

describe("Open in Findings: the same findings", () => {
  it("finds the objects in no app with the 'no app' choice Health passes on", () => {
    const all = [
      { entity: ent("a:index:main", { app: "search" }), check: "freshness", status: "warning", message: "m" },
      { entity: ent("a:index:loose"), check: "freshness", status: "warning", message: "m" },
    ] as Finding[];
    expect(filterFindings(all, { app: NO_OWNER }).map((x) => x.entity.name)).toEqual(["loose"]);
    expect(filterFindings(all, { app: "search" }).map((x) => x.entity.name)).toEqual(["main"]);
    // Health's "no owner" and "no app" are the same value as Findings'.
    expect(NONE).toBe(NO_OWNER);
  });

  it("matches Health's Splunk owner with splunkOwner, not the team-first owner", () => {
    const all = [
      { entity: ent("a:savedSearch:x", { owner: "admin", annotations: { owners: ["SOC"] } } as Partial<Entity>), check: "c", status: "warning", message: "m" },
      { entity: ent("a:savedSearch:y", { owner: "admin" }), check: "c", status: "warning", message: "m" },
    ] as Finding[];
    expect(filterFindings(all, { splunkOwner: "admin" })).toHaveLength(2);
    expect(filterFindings(all, { owner: "admin" })).toHaveLength(1);
  });
});

describe("Health's Contains", () => {
  it("finds findings by Splunk owner and owning team, as its placeholder says", () => {
    const list = [
      item(ent("a:index:one", { owner: "admin" }), "warning"),
      item(ent("a:index:two", { owner: "bob", annotations: { owners: ["Platform Team"] } } as Partial<Entity>), "warning"),
    ];
    expect(filterItems(list, { text: "admin" }).map((x) => x.entity.name)).toEqual(["one"]);
    expect(filterItems(list, { text: "platform team" }).map((x) => x.entity.name)).toEqual(["two"]);
  });
});

describe("the trend's point for this build", () => {
  const at = "2026-12-24T05:22:00Z";
  const history = [
    { at: "2026-12-23T05:00:00Z", critical: 1, warning: 1, findings: 2 },
    { at, critical: 1, warning: 1, findings: 2, unused: 7 },
  ];
  const list = [
    item(ent("a:index:x"), "critical"), item(ent("a:index:x"), "warning", "volume"),
    item(ent("a:index:y"), "critical"), item(ent("a:index:z"), "warning"),
  ];
  it("is counted as the tiles are, with the checks added as the catalog loads", () => {
    const t = withThisBuild(history, at, list);
    expect(t[1]).toEqual({ at, critical: 2, warning: 1, findings: 4, unused: 7 });
    expect(t[0]).toBe(history[0]);
  });
  it("is left alone when the last point is another build's", () => {
    expect(withThisBuild(history, "2026-12-25T00:00:00Z", list)).toBe(history);
    expect(withThisBuild([], at, list)).toEqual([]);
  });
});

describe("Build parts intro", () => {
  const html = page("/build-parts", <BuildPartsLibrary q="" />, new Catalog(bundleOf([{ id: "a", name: "A", kind: "splunkEnterprise" }] as CatalogBundle["instances"], [])));
  const steps = Object.values((manifest as unknown as { parts: Record<string, { steps: { method?: string }[] }> }).parts).flatMap((p) => p.steps);
  it("does not call the library read-only when it lists writes", () => {
    if (steps.some((s) => s.method)) {
      expect(html).not.toContain("Read-only throughout");
      expect(html).toContain("Read-only, except");
    } else expect(html).toContain("Read-only throughout");
  });
  it("gives as its example a step the library has", () => {
    const m = /Step (\d+)\.(\d+) is part \1&#x27;s \w+ step;/.exec(html);
    expect(m).not.toBeNull();
    expect(m![2]).not.toBe("1"); // a later step, when a part has one
  });
});

describe("Roles of user, with several stacks", () => {
  const cls = [{ name: "PII", sensitive: true, derived: false, how: "annotated" }];
  const store = (id: string) => ent(id, { governance: { classifications: cls, access: { roles: [], filteredRoles: [], users: [], everyone: false } } } as Partial<Entity>);
  const reach = (id: string) => ({ governance: { sensitiveAccess: [{ id, classifications: ["PII"], how: "search" }] } });
  const c = new Catalog(bundleOf(
    [{ id: "a", name: "Acme", kind: "splunkEnterprise" }, { id: "b", name: "Acme staging", kind: "splunkEnterprise" }] as CatalogBundle["instances"],
    [
      store("a:index:pii"), store("b:index:pii"),
      ent("a:role:admin", reach("a:index:pii") as Partial<Entity>), ent("b:role:admin", reach("b:index:pii") as Partial<Entity>),
      ent("a:user:admin", { displayName: "Administrator", ...reach("a:index:pii") } as Partial<Entity>),
      ent("b:user:admin", { displayName: "Administrator", ...reach("b:index:pii") } as Partial<Entity>),
    ],
  ));
  it("says which stack each user is on", () => {
    const html = page("/governance", <GovernancePage />, c);
    expect(html).toContain(">Administrator (Acme)</option>");
    expect(html).toContain(">Administrator (Acme staging)</option>");
  });
});
