/** Splunk support lifecycle on Servers, the app version matrix on Stacks (and app pages), and
 * the Deployment page's Fleet tab. */
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { CatalogCtx } from "./CatalogContext";
import { demoBundle } from "./demoCatalog.testutil";
import { servers, type ServerRow } from "./servers";
import { cutFrom } from "./stacks";
import {
  cloudStacks, majorMinor, supportAsOf, supportOf, supportProduct, supportTable, supportText, supportWarningDays, versionStates, type SupportTable,
} from "./supportLifecycle";
import { appOnOtherStacks, filterRows, isNewer, matrixCsv, ownCell, versionMatrix } from "./appVersionMatrix";
import { DEFAULT_MAX_CLIENTS, fleetFlags, maxClients } from "./fleetHygiene";
import { ServersPage } from "../pages/ServersPage";
import { StacksPage } from "../pages/StacksPage";
import { DeploymentPage } from "../pages/DeploymentPage";
import { OtherStacks } from "../components/OtherStacks";

const demo = new Catalog(demoBundle());

function page(path: string, element: ReactElement, catalog = demo): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>);
}

const row = (over: Partial<ServerRow>): ServerRow => ({
  key: "k", name: "n", roles: [], otherVersions: [], built: [], stacks: [], states: [], streams: [], indexes: [], serverClasses: [], apps: [], managedBy: [], checks: [], objects: [],
  ...over,
});
const TABLE: SupportTable = { asOf: "2026-12-01", enterprise: { "9.3": "2026-07-24", "9.4": "2026-12-16", "10.0": "2027-07-28" }, universalForwarder: { "9.2": "2026-01-31" } };
const ent = (id: string, type: string, instance: string, properties: Record<string, unknown> = {}): Entity =>
  ({ id, type, name: id.split(":").pop()!, instance, product: "splunk", properties } as unknown as Entity);

describe("Splunk support lifecycle", () => {
  it("reads a release as major.minor", () => {
    expect(majorMinor("9.4.17")).toBe("9.4");
    expect(majorMinor("10.06.1")).toBe("10.6");
    expect(majorMinor("beta")).toBeUndefined();
  });

  it("says out of support, ending soon, supported, or not in the table", () => {
    const at = "2026-11-06T00:00:00Z";
    const s = (version: string, roles = ["Indexer"]) => supportOf(row({ version, roles }), TABLE, at, 180, new Set());
    expect(s("9.3.2")).toMatchObject({ state: "past", ends: "2026-07-24", product: "enterprise" });
    expect(s("9.4.17")).toMatchObject({ state: "soon", days: 40 });
    expect(s("10.0.1")?.state).toBe("ok");
    expect(s("9.5.0")?.state).toBe("unknown"); // between two listed releases, not listed
    expect(s("9.2.1", ["Universal forwarder", "Deployment client"])).toMatchObject({ state: "past", product: "universalForwarder" });
    expect(supportText(s("9.4.17")!)).toBe("2026-12-16 (in 40 days)");
    expect(supportText(s("9.3.2")!)).toBe("2026-07-24 (ended)");
    // A shorter threshold: no longer "soon".
    expect(supportOf(row({ version: "9.4.1", roles: ["Indexer"] }), TABLE, at, 30, new Set())?.state).toBe("ok");
  });

  it("calls a release older than the table out of support, comparing numbers", () => {
    const at = "2026-11-06T00:00:00Z";
    const s = (version: string, roles = ["Indexer"]) => supportOf(row({ version, roles }), TABLE, at, 180, new Set());
    for (const v of ["6.6.12", "7.0.3", "8.0.0", "9.2.9"]) expect(s(v)).toMatchObject({ state: "past", olderThan: "9.3", ends: "2026-07-24" });
    expect(supportText(s("7.0.3")!)).toBe("by 2026-07-24 (older than 9.3)");
    expect(s("10.10.0")?.state).toBe("unknown"); // newer than 9.3 numerically, not listed
    expect(s("7.1.0", ["Universal forwarder"])).toMatchObject({ state: "past", olderThan: "9.2" });
    // The shipped table lists old releases by their own dates.
    const shipped = supportTable(new Catalog({ ...demoBundle(), ingestionReport: [] }));
    expect(supportOf(row({ version: "6.6.1", roles: ["Universal forwarder"] }), shipped, at, 180, new Set())).toMatchObject({ state: "past", ends: "2019-10-22" });
    expect(supportOf(row({ version: "5.0.2", roles: ["Indexer"] }), shipped, at, 180, new Set())).toMatchObject({ state: "past", olderThan: "6.0" });
  });

  it("counts calendar days as the versionEndOfSupport check does", () => {
    const s = (at: string, warn = 180) => supportOf(row({ version: "9.4.1", roles: ["Indexer"] }), TABLE, at, warn, new Set());
    // Late in the build's day: still 40 days, as the check's "in 40 days".
    expect(s("2026-11-06T23:30:00Z")?.days).toBe(40);
    expect(s("2026-11-06T23:30:00+02:00")?.days).toBe(40); // the date written in the time, as as_of.date()
    // On the end date: a warning ("in 0 days"), not past; the day after: past.
    expect(s("2026-12-16T22:00:00Z")).toMatchObject({ state: "soon", days: 0 });
    expect(supportText(s("2026-12-16T22:00:00Z")!)).toBe("2026-12-16 (in 0 days)");
    expect(s("2026-12-17T00:01:00Z")).toMatchObject({ state: "past", days: -1 });
    // Exactly warningDays ahead: soon; one day more: ok (as the check raises nothing).
    expect(s("2026-11-06T23:59:00Z", 40)?.state).toBe("soon");
    expect(s("2026-11-05T00:01:00Z", 40)?.state).toBe("ok");
  });

  it("filters Servers by each support state", () => {
    const b = demoBundle();
    const c = new Catalog({ ...b, ingestionReport: [{ connector: "health", status: "ok", message: "as of 2026-11-06T07:40:00Z", supportTable: { asOf: "2026-12-01", enterprise: { "9.4": "2026-12-16", "10.0": "2027-07-28" }, universalForwarder: { "9.4": "2026-12-16" } } }] } as unknown as CatalogBundle);
    const soon = page("/servers?support=soon", <ServersPage />, c);
    expect(soon).toContain("(in 40 days)");
    expect(soon).not.toContain("(ended)");
    const unknown = page("/servers?support=unknown", <ServersPage />, c);
    expect(unknown).toContain("not in the table");
    expect(unknown).not.toContain("(in 40 days)");
  });

  it("leaves out Splunk Cloud and what is not Splunk", () => {
    expect(supportProduct(row({ roles: ["Splunk Cloud"] }), new Set())).toBeUndefined();
    expect(supportProduct(row({ roles: ["Indexer"], objects: [ent("c:splunkServer:i", "splunkServer", "c")] }), new Set(["c"]))).toBeUndefined();
    // A forwarder sending to a Cloud stack is the customer's.
    expect(supportProduct(row({ roles: ["Universal forwarder"], objects: [ent("c:forwarder:f", "forwarder", "c")] }), new Set(["c"]))).toBe("universalForwarder");
    expect(supportProduct(row({ roles: ["SOAR"] }), new Set())).toBeUndefined();
    expect(supportProduct(row({ roles: ["Heavy forwarder", "Deployment client"] }), new Set())).toBe("enterprise");
  });

  it("uses the build's table and threshold, else the shipped ones", () => {
    const own = { ...demoBundle(), ingestionReport: [{ connector: "health", status: "ok", message: "as of 2027-02-01T00:00:00Z", thresholds: { supportEndsWarningDays: 90 }, supportTable: { asOf: "2027-01-15", origin: "override", enterprise: { "9.4": "2027-06-30" }, universalForwarder: {} } }] } as unknown as CatalogBundle;
    const c = new Catalog(own);
    expect(supportTable(c)).toMatchObject({ asOf: "2027-01-15", origin: "override", enterprise: { "9.4": "2027-06-30" } });
    expect(supportWarningDays(c)).toBe(90);
    expect(supportAsOf(c)).toBe("2027-02-01T00:00:00Z");
    const shipped = new Catalog({ ...demoBundle(), ingestionReport: [] });
    expect(supportTable(shipped).origin).toBe("shipped");
    expect(supportTable(shipped).enterprise["9.4"]).toBe("2026-12-16");
    expect(supportWarningDays(shipped)).toBe(180);
  });

  it("colours each version by its worst server", () => {
    const rows = [row({ key: "a", version: "9.4.1", roles: ["Indexer"] }), row({ key: "b", version: "9.4.1", roles: ["Indexer"] }), row({ key: "c", version: "10.0.0", roles: ["Indexer"] })];
    const states = versionStates(rows, (r) => supportOf(r, TABLE, "2026-11-06T00:00:00Z", 180, new Set()));
    expect(states.get("9.4.1")).toBe("soon");
    expect(states.get("10.0.0")).toBe("ok");
  });

  it("flags the demo's servers as of its recording, not its build date", () => {
    const at = supportAsOf(demo);
    expect(at?.startsWith("2026-11-06")).toBe(true);
    const cloud = cloudStacks(demo);
    const states = servers(demo).map((r) => supportOf(r, supportTable(demo), at, supportWarningDays(demo), cloud)?.state);
    expect(states).toContain("past");
    expect(states).toContain("soon");
  });

  it("shows the column, the tile and the coloured chart on Servers", () => {
    const html = page("/servers", <ServersPage />);
    expect(html).toContain("Support ends");
    expect(html).toContain("out of support");
    expect(html).toContain("version-fill support-");
    expect(html).toContain("Support table as of 2026-12-29");
    const only = page("/servers?support=past", <ServersPage />);
    expect(only).toContain("(ended)");
    expect(only).not.toContain("(in ");
  });
});

describe("app versions across stacks and deployment servers", () => {
  it("compares versions number by number", () => {
    expect(isNewer("1.10", "1.9")).toBe(true);
    expect(isNewer("2.0", "2.0.0")).toBe(false);
    expect(isNewer("x", "1")).toBeUndefined();
  });

  const bundle = (): CatalogBundle => ({
    ...demoBundle(),
    instances: [{ id: "p", name: "Prod", kind: "splunkEnterprise", version: "9.4.1" }, { id: "d", name: "Dev", kind: "splunkEnterprise", version: "9.1.0" }],
    entities: [
      ent("p:app:Splunk_TA_windows", "app", "p", { version: "8.9.0", splunkbase: { uid: 742, title: "Splunk Add-on for Microsoft Windows", latestVersion: "9.0.1", compatible: true } }),
      ent("d:app:splunk_ta_windows", "app", "d", { version: "8.1.0", splunkbase: { uid: 742, latestVersion: "9.0.1", compatible: false } }),
      ent("p:app:acme_private", "app", "p", { version: "1.0" }),
      ent("d:app:acme_private", "app", "d", { version: "1.0" }),
      ent("p:app:search", "app", "p", { version: "9.4.1" }),
    ],
    edges: [],
    ingestionReport: [],
  } as unknown as CatalogBundle);

  it("matches by Splunkbase id, flags differences, updates and incompatibility", () => {
    const c = new Catalog(bundle());
    const m = versionMatrix(c);
    expect(m.columns.map((x) => x.id)).toEqual(["stack:p", "stack:d"]);
    const win = m.rows.find((r) => r.key === "sb:742")!;
    expect(win.names.sort()).toEqual(["Splunk_TA_windows", "splunk_ta_windows"]);
    expect(win.cells.get("stack:p")!.flags).toEqual(["behind"]);
    expect(win.cells.get("stack:d")!.flags.sort()).toEqual(["behind", "differs", "incompatible"]);
    const priv = m.rows.find((r) => r.key === "app:acme_private")!;
    expect(priv.flagged).toBe(false);
    // Splunk's own apps are hidden unless asked for; filters by source and flags.
    expect(filterRows(m.rows, {}).map((r) => r.key)).not.toContain("app:search");
    expect(filterRows(m.rows, { builtIn: true }).map((r) => r.key)).toContain("app:search");
    expect(filterRows(m.rows, { source: "private" }).map((r) => r.key)).toEqual(["app:acme_private"]);
    expect(filterRows(m.rows, { flagged: true }).map((r) => r.key)).toEqual(["sb:742"]);
    const csv = matrixCsv(m);
    expect(csv.header).toEqual(["App", "Folder", "Splunkbase", "Latest on Splunkbase", "Most common", "Prod", "Dev"]);
    expect(csv.row(win)[6]).toContain("8.1.0 (");
  });

  it("gives an app page its versions on the other stacks", () => {
    const c = new Catalog(bundle());
    const others = appOnOtherStacks(c, c.byId.get("p:app:Splunk_TA_windows")!);
    expect(others).toEqual([expect.objectContaining({ instance: "d", name: "Dev", version: "8.1.0" })]);
    const html = page("/entity/x", <OtherStacks catalog={c} entity={c.byId.get("p:app:Splunk_TA_windows")!} />, c);
    expect(html).toContain("<th>Version</th>");
    expect(html).toContain("Other version (this one: 8.9.0)");
    expect(html).toContain("not listed for this stack");
  });

  it("keeps both folders of one app on a stack, and flags them", () => {
    const b = bundle();
    b.entities.push(ent("p:app:TA-windows-old", "app", "p", { version: "7.0.0", splunkbase: { uid: 742 } }));
    const c = new Catalog(b);
    const m = versionMatrix(c);
    const win = m.rows.find((r) => r.key === "sb:742")!;
    const cell = win.cells.get("stack:p")!;
    expect(cell.others?.map((o) => o.entity.name)).toEqual(["TA-windows-old"]);
    expect(cell.flags).toContain("duplicate");
    expect(matrixCsv(m).row(win)[5]).toContain("TA-windows-old 7.0.0");
    // The second folder's page still finds its row: its own version, and the other stacks.
    const old = c.byId.get("p:app:TA-windows-old")!;
    expect(ownCell(c, old)?.version).toBe("7.0.0");
    expect(appOnOtherStacks(c, old)).toEqual([expect.objectContaining({ instance: "d", version: "8.1.0" })]);
  });

  it("works a narrowed view's matrix out apart from the whole catalog's", () => {
    const whole = demoBundle();
    const part = cutFrom({ ...whole, instances: whole.instances.filter((i) => i.id === "acme"), entities: whole.entities.filter((e) => e.instance === "acme") }, whole);
    const narrow = versionMatrix(new Catalog(part));
    const full = versionMatrix(new Catalog(whole));
    expect(narrow).not.toBe(full);
    // The whole catalog's deployment server columns are not fixed by the narrowed view seen first.
    expect(full.columns.filter((c) => c.kind === "deployment").map((c) => c.id).sort()).toEqual(["ds:acme-ds", "ds:acme-ds-eu"]);
  });

  it("marks deployment servers' and heavy forwarders' own apps, and leaves them out of other stacks", () => {
    const m = versionMatrix(demo);
    const machine = Object.fromEntries(m.columns.filter((c) => c.kind === "stack").map((c) => [c.id, c.machine]));
    expect(machine["stack:acme-ds"]).toBe("deployment server");
    expect(machine["stack:acme-ds-eu"]).toBe("deployment server");
    expect(machine["stack:hf-acme-01"]).toBe("heavy forwarder");
    expect(machine["stack:acme"]).toBeUndefined();
    const app = demo.bundle.entities.find((e) => e.type === "app" && e.instance === "acme" && !e.name.startsWith("splunk"))!;
    const others = appOnOtherStacks(demo, app).map((o) => o.instance);
    expect(others).not.toContain("acme-ds");
    expect(others).not.toContain("hf-acme-01");
    expect(page("/stacks?view=apps", <StacksPage />)).toContain("deployment server&#x27;s own apps");
  });

  it("points the selected tab at a tab panel in both views", () => {
    for (const path of ["/stacks", "/stacks?view=apps"]) {
      const html = page(path, <StacksPage />);
      expect(html).toContain('aria-controls="stacks-panel"');
      expect(html).toContain('id="stacks-panel" role="tabpanel"');
    }
    expect(page("/stacks", <StacksPage />)).toContain('aria-labelledby="stacks-tab-objects"');
  });

  it("adds the deployment servers' apps to the demo's matrix and shows the tab", () => {
    const m = versionMatrix(demo);
    expect(m.columns.some((c) => c.kind === "deployment")).toBe(true);
    expect(m.columns.some((c) => c.kind === "stack")).toBe(true);
    const html = page("/stacks?view=apps", <StacksPage />);
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain("App versions by stack and deployment server");
    expect(html).toContain("Download CSV");
  });
});

describe("fleet hygiene", () => {
  it("finds the demo's empty class, unclassed client, dual-managed machine and unmanaged forwarder", () => {
    const f = fleetFlags(demo);
    expect(f.emptyClasses.map((x) => x.cls.name)).toEqual(["eu_windows_hosts"]);
    expect(f.unclassed.map((c) => c.displayName)).toEqual(["uf-eu-02"]);
    expect(f.dualManaged.map((d) => d.row.name)).toContain("uf-eu-01");
    expect(f.unmanaged.map((r) => r.name)).toContain("uf-dmz-07");
    // Forwarders the deployment servers manage are not listed.
    expect(f.unmanaged.map((r) => r.name)).not.toContain("web-01");
    expect(f.maxClients).toBe(maxClients(demo));
    expect(f.overloaded).toEqual([]);
    expect(f.total).toBe(f.emptyClasses.length + f.unclassed.length + f.dualManaged.length + f.unmanaged.length);
  });

  it("warns above the client threshold of the health report", () => {
    const b = { ...demoBundle(), ingestionReport: [{ connector: "health", status: "ok", thresholds: { deploymentServerMaxClients: 2 } }] } as unknown as CatalogBundle;
    const c = new Catalog(b);
    expect(maxClients(c)).toBe(2);
    expect(fleetFlags(c).overloaded.length).toBeGreaterThan(0);
    expect(page("/servers", <ServersPage />, c)).toContain("overloaded deployment server");
    expect(maxClients(new Catalog({ ...demoBundle(), ingestionReport: [] }))).toBe(DEFAULT_MAX_CLIENTS);
  });

  it("calls a forwarder unmanaged only when a stack it sends to has a deployment server built", () => {
    const b = demoBundle();
    const c = new Catalog({
      ...b,
      instances: [...b.instances, { id: "other", name: "Other", kind: "splunkEnterprise", version: "9.4.1" }],
      entities: [...b.entities, ent("other:forwarder:uf-lone-01", "forwarder", "other", { seenSending: true })],
    } as unknown as CatalogBundle);
    const names = fleetFlags(c).unmanaged.map((r) => r.name);
    expect(names).toContain("uf-dmz-07"); // sends to acme, whose forwarders a deployment server built here manages
    expect(names).not.toContain("uf-lone-01"); // sends only to a stack with no deployment server built
  });

  it("lists as empty only the classes the build counted as empty (the finding's)", () => {
    const b = demoBundle();
    const c = new Catalog({ ...b, entities: b.entities.map((e) => e.type === "serverClass" ? { ...e, properties: { ...e.properties, clientCount: undefined } } : e) } as unknown as CatalogBundle);
    expect(fleetFlags(c).emptyClasses).toEqual([]);
  });

  it("flags nothing without a deployment server", () => {
    const b = demoBundle();
    const c = new Catalog({ ...b, entities: b.entities.filter((e) => !["serverClass", "deploymentClient", "deploymentApp"].includes(e.type)) });
    expect(fleetFlags(c).total).toBe(0);
  });

  it("shows the Fleet tab on Deployment and a tile on Servers", () => {
    const html = page("/deployment?view=fleet", <DeploymentPage />);
    expect(html).toContain("Server classes that match no client");
    expect(html).toContain("eu_windows_hosts");
    expect(html).toContain("uf-dmz-07");
    expect(html).toContain("phonehome");
    expect(page("/servers", <ServersPage />)).toContain("fleet hygiene flags");
  });
});
