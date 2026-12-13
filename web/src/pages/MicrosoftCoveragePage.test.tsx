import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { withAzureSettings, type AzureDiagnostic } from "../lib/azureDiagnostics";
import { MicrosoftCoveragePage } from "./MicrosoftCoveragePage";

const hubInput = (name: string, hub: string, instance = "a") =>
  ({
    id: `${instance}:input:mscs_azure_event_hub://${name}`, type: "input", name: `mscs_azure_event_hub://${name}`, product: "splunk", instance, disabled: false,
    properties: {
      index: "azure", sourcetype: "mscs:azure:eventhub",
      microsoft: { service: "Event Hubs", addOn: "Splunk Add-on for Microsoft Cloud Services", settings: { event_hub_namespace: "ns1", event_hub_name: hub, consumer_group: name } },
    },
  }) as unknown as Entity;
const setting = (name: string, resourceType: string, logs: string[], hub: string): AzureDiagnostic =>
  ({ _key: name, kind: "azureDiagnosticSetting", name, resourceType, resourceName: name, eventHubNamespace: "ns1", eventHubName: hub, logs, logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" });
const bundle = (entities: Entity[]): CatalogBundle => ({
  schemaVersion: "0.1.2", generatedAt: "2026-01-10T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }, { id: "b", name: "B", kind: "splunkEnterprise" }],
  entities, edges: [],
}) as CatalogBundle;

const catalog = new Catalog(withAzureSettings(bundle([hubInput("entra", "aad"), hubInput("other", "aad", "b")]), [
  setting("entra", "microsoft.aadiam", ["SignInLogs", "AuditLogs"], "aad"),
  setting("kv", "Microsoft.KeyVault/vaults", ["AuditEvent"], "nobody-reads"),
  setting("st", "Microsoft.Storage/storageAccounts", ["StorageRead"], "nobody-reads-either"),
]));

function page(path: string, scope = ""): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope, setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}><MicrosoftCoveragePage /></MemoryRouter></CatalogCtx.Provider>);
}
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

describe("Microsoft cloud log coverage page", () => {
  it("puts the tiles in the Key logs tab, says severity in words and offers a print report", () => {
    const html = page("/microsoft-coverage");
    const panel = html.slice(html.indexOf('id="ms-panel"'));
    expect(panel).toContain("coverage score");
    expect(html.indexOf('role="tablist"')).toBeLessThan(html.indexOf("coverage score"));
    expect(text(html)).toContain("Print report");
    // Status icons are hidden from screen readers; the words carry the state.
    expect(html).toMatch(/<span aria-hidden="true">✕ <\/span>Not collected/);
    // The priority chip reads "priority: high", not "priorityhigh".
    expect(html).toContain('priority</span><span class="visually-hidden">: </span>');
  });

  it("does not make a tile with nothing to show a filter", () => {
    const html = page("/microsoft-coverage?stack=b");
    const tiles = [...html.matchAll(/<(div|button)[^>]*class="tile stat-tile([^"]*)"[^>]*><span class="tile-num">(\d+)/g)].map((m) => ({ tag: m[1], cls: m[2], n: Number(m[3]) }));
    expect(tiles).toHaveLength(6);
    expect(tiles.some((t) => t.n === 0)).toBe(true);
    // The score is a figure; any other tile with 0 is a figure too, not a button that shows nothing.
    for (const t of tiles.slice(1)) expect(t.tag).toBe(t.n ? "button" : "div");
  });

  it("says a fix several event hubs share once, lettered, and each row points to it", () => {
    const t = text(page("/microsoft-coverage?view=hubs"));
    // Two hubs nobody reads share one fix; the hub that is read has none.
    expect(t).toContain("What to do, for several of these");
    expect(t.match(/Fix: see A above/g)).toHaveLength(2);
    expect(t).toMatch(/Sent, not read/);
  });

  it("says when a link asks for a stack the stack picker leaves out, rather than show another stack", () => {
    const t = text(page("/microsoft-coverage?stack=zzz", "a"));
    expect(t).toContain("This link asked for the stack zzz");
    expect(t).toContain("Show all stacks");
  });
});
