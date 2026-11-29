/** Pages and panels with one stack chosen in the header, and other fixes of what they show. */
import { afterEach, describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx, scopedBundle } from "../lib/CatalogContext";
import { governanceCounts } from "../lib/governance";
import { measuredAt } from "../lib/health";
import { filterItems, NONE, type Item } from "../lib/healthView";
import { applyTheme } from "../lib/theme";
import { changedRow } from "../pages/ChangesPage";
import { NotFound } from "../pages/EntityPage";
import { GovernancePage } from "../pages/GovernancePage";
import { stacksBundle } from "../lib/stacksCatalog.testutil";
import { CompareMany } from "./CompareMany";
import { SourcetypeFieldLineage } from "./SourcetypeFieldLineage";
import { TierPanel } from "./TierPanel";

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

const tiers = bundleOf(
  [
    { id: "ds1", name: "DS One", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
    { id: "ds2", name: "DS Two", kind: "splunkEnterprise", properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "ds1", relaysApps: false } } },
  ] as CatalogBundle["instances"],
  [
    ent("ds1:deploymentClient:ds2", { properties: { deploymentServerInstance: "ds2" } }),
    ent("ds1:deploymentApp:base"),
    ent("ds2:deploymentApp:base", { properties: { receivedFrom: "ds1:deploymentApp:base" } }),
  ],
  { edges: [{ from: "ds1:deploymentApp:base", to: "ds2:deploymentApp:base", type: "deploys" }] as CatalogBundle["edges"] },
);

describe("deployment tiers with one stack chosen", () => {
  it("tells of the other stack's deployment server from the whole catalog", () => {
    const one = new Catalog(scopedBundle(tiers, "ds1"));
    const html = page("/", <TierPanel catalog={one} entity={one.byId.get("ds1:deploymentClient:ds2")!} />, one);
    expect(html).toContain("DS Two");
    expect(html).toContain("(tier 2)");
    expect(html).toContain("it does not pass them on");
    expect(html).not.toContain("instance=ds2"); // a search of a stack not shown finds nothing
    // The copy passed on to the other tier: its edge is in the whole catalog only.
    const app = page("/", <TierPanel catalog={one} entity={one.byId.get("ds1:deploymentApp:base")!} />, one);
    expect(app).toContain("Passed on through the deployment server");
    expect(app).toContain("DS Two");
  });

  it("names the upstream app and its stack", () => {
    const two = new Catalog(scopedBundle(tiers, "ds2"));
    const html = page("/", <TierPanel catalog={two} entity={two.byId.get("ds2:deploymentApp:base")!} />, two);
    expect(html).toContain(">base</a> on the upstream deployment server DS One");
  });

  it("says on which stack an object of another stack is, with a way to show it", () => {
    const one = new Catalog(scopedBundle(tiers, "ds1"));
    const html = page("/", <NotFound catalog={one} id="ds2:deploymentApp:base" />, one);
    expect(html).toContain("On another stack");
    expect(html).toContain("is on the stack DS Two");
    expect(html).toContain("Show DS Two");
    expect(html).toContain("Show every stack");
    expect(page("/", <NotFound catalog={one} id="nope:index:x" />, one)).toContain("Not found");
  });
});

describe("governance counts of one stack", () => {
  it("counts the stack's sensitive stores and those every role can read", () => {
    const pii = { governance: { classifications: [{ name: "PII", sensitive: true, derived: false, how: "annotated" }], access: { roles: [], filteredRoles: [], users: [], everyone: true } } };
    const masked = { governance: { classifications: [{ name: "PII", sensitive: true, derived: false, how: "annotated" }], access: { roles: [], filteredRoles: [], users: [], everyone: true, masked: true } } };
    expect(governanceCounts([
      ent("a:index:pii", pii as Partial<Entity>),
      ent("a:lookup:masked", masked as Partial<Entity>),
      ent("a:savedSearch:reader", { governance: { classifications: [{ name: "PII", sensitive: true, derived: true, how: "lineage" }] } } as Partial<Entity>),
    ])).toEqual({ sensitiveStores: 2, exposedToEveryone: 1 });
  });

  it("says a classification is not in the catalog rather than showing zeros", () => {
    const pii = { governance: { classifications: [{ name: "PII.Email", sensitive: true, derived: false, how: "annotated" }] } };
    const c = new Catalog(bundleOf([{ id: "a", name: "A", kind: "splunkEnterprise" }] as CatalogBundle["instances"], [ent("a:index:pii", pii as Partial<Entity>)]));
    const html = page("/governance?classification=PHI", <GovernancePage />, c);
    expect(html).toContain("No sensitive data in this catalog is classified <code>PHI</code>");
    expect(html).toContain("Show any sensitive data");
    expect(page("/governance?classification=PII", <GovernancePage />, c)).not.toContain("No sensitive data in this catalog is classified");
  });
});

describe("ages from each stack's own measuring time", () => {
  it("takes the health report of the object's stack", () => {
    const b = { generatedAt: "2026-11-29T00:00:00Z", ingestionReport: [
      { connector: "health", status: "ok", instance: "a", message: "as of 2026-11-01T00:00:00Z" },
      { connector: "health", status: "ok", instance: "b", message: "as of 2026-11-20T00:00:00Z" },
    ] } as unknown as CatalogBundle;
    expect(new Date(measuredAt(b, "b")).toISOString()).toBe("2026-11-20T00:00:00.000Z");
    expect(new Date(measuredAt(b, "a")).toISOString()).toBe("2026-11-01T00:00:00.000Z");
    expect(new Date(measuredAt(b, "c")).toISOString()).toBe("2026-11-29T00:00:00.000Z"); // measured no health
    expect(new Date(measuredAt(b)).toISOString()).toBe("2026-11-01T00:00:00.000Z");
  });
});

describe("changes of older builds", () => {
  it("counts objects gone since, named from the build that removed them", () => {
    const c = new Catalog(bundleOf([{ id: "a", name: "A", kind: "splunkEnterprise" }] as CatalogBundle["instances"], [ent("a:index:main")]));
    const builds = [
      { generatedAt: "2", previousGeneratedAt: "1", added: [], modified: [], removed: [{ id: "a:macro:m", type: "macro", name: "m (1)" }], details: {} },
      { generatedAt: "1", previousGeneratedAt: "0", added: ["a:macro:m", "a:lookup:gone"], modified: ["a:index:main"], removed: [], details: {} },
    ];
    expect(changedRow(c, builds, 1, "a:macro:m")).toEqual({ id: "a:macro:m", type: "macro", name: "m (1)" });
    expect(changedRow(c, builds, 1, "a:lookup:gone")).toEqual({ id: "a:lookup:gone", type: "lookup", name: "gone" });
    expect(changedRow(c, builds, 1, "a:index:main").entity?.name).toBe("main");
  });
});

describe("findings of objects with no owner or app", () => {
  it("filters to those only", () => {
    const item = (owner?: string, app?: string) => ({ entity: ent(`a:savedSearch:${owner ?? "x"}${app ?? ""}`, { owner, app }), check: "c", status: "warning", message: "", section: "searches", isNew: false, handled: false }) as unknown as Item;
    const all = [item("alice", "search"), item(undefined, "search"), item("bob")];
    expect(filterItems(all, { owner: NONE }).map((x) => x.entity.owner)).toEqual([undefined]);
    expect(filterItems(all, { app: NONE }).map((x) => x.entity.owner)).toEqual(["bob"]);
    expect(filterItems(all, { owner: "alice" })).toHaveLength(1);
  });
});

describe("comparing same-named objects of two stacks", () => {
  it("names their stacks in the tiles and on the remove buttons", () => {
    const st = (i: string) => ent(`${i}:sourcetype:access`, { properties: { fields: [{ name: "status" }] } } as Partial<Entity>);
    const b = bundleOf(stacksBundle.instances, [st("prod"), st("dr"), ent("prod:dataModel:Web")]);
    const c = new Catalog(b);
    const html = page("/", <CompareMany catalog={c} ids={["prod:sourcetype:access", "dr:sourcetype:access", "prod:dataModel:Web"]} onRemove={() => undefined} />, c);
    expect(html).toContain('aria-label="Remove access (Prod)"');
    expect(html).toContain('aria-label="Remove access (DR)"');
    expect(html).toContain('aria-label="Remove Web"');
    expect(html).toContain("fields in access (DR)");
  });
});

describe("field lineage of a sourcetype with none of its data model's fields", () => {
  it("draws the readers in their own column, not over the data model column", () => {
    const b = bundleOf([{ id: "a", name: "A", kind: "splunkEnterprise" }] as CatalogBundle["instances"], [
      ent("a:sourcetype:st"), ent("a:field:st/foo"), ent("a:dataModel:Web"), ent("a:savedSearch:s"),
    ], { edges: [
      { from: "a:sourcetype:st", to: "a:field:st/foo", type: "contains" },
      { from: "a:dataModel:Web", to: "a:sourcetype:st", type: "reads" },
      { from: "a:savedSearch:s", to: "a:field:st/foo", type: "readsField" },
    ] as CatalogBundle["edges"] });
    const c = new Catalog(b);
    const html = page("/", <SourcetypeFieldLineage catalog={c} entity={c.byId.get("a:sourcetype:st")!} />, c);
    expect(html).not.toContain("Data model fields");
    expect(html).not.toContain(">Web</a>"); // no empty data model heading under the readers
    expect(html).toContain('left:340px;width:220px">Read by (1)');
  });
});

describe("automatic theme", () => {
  const doc = globalThis.document;
  afterEach(() => { (globalThis as { document?: unknown }).document = doc; });

  it("does not apply Splunk's theme over a choice made while it loaded", async () => {
    const root = { dataset: {} as Record<string, string> };
    (globalThis as { document?: unknown }).document = { documentElement: root };
    let answer: (r: Response) => void = () => undefined;
    const slow = () => new Promise<Response>((r) => { answer = r; });
    const auto = applyTheme("auto", slow, true);
    await applyTheme("light");
    answer(new Response(JSON.stringify({ entry: [{ content: { theme: "dark" } }] })));
    await auto;
    expect(root.dataset.theme).toBe("light");
  });
});
