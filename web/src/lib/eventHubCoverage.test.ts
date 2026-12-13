import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { withAzureSettings, type AzureDiagnostic } from "./azureDiagnostics";
import { eventHubCoverage, hubCounts } from "./eventHubCoverage";
import { scopedBundle } from "./CatalogContext";

const hubInput = (name: string, hub: string, p: { ns?: string; cg?: string; index?: string; instance?: string; disabled?: boolean; observed?: Record<string, unknown> } = {}) =>
  ({
    id: `${p.instance ?? "a"}:input:mscs_azure_event_hub://${name}`, type: "input", name: `mscs_azure_event_hub://${name}`, product: "splunk",
    instance: p.instance ?? "a", disabled: !!p.disabled,
    properties: {
      index: p.index ?? "azure", sourcetype: "mscs:azure:eventhub",
      microsoft: { service: "Event Hubs", addOn: "Splunk Add-on for Microsoft Cloud Services", settings: { event_hub_namespace: p.ns ?? "ns1", event_hub_name: hub, ...(p.cg ? { consumer_group: p.cg } : {}) } },
      ...(p.observed ? { observed: p.observed } : {}),
    },
  }) as unknown as Entity;
const setting = (name: string, resourceType: string, logs: string[], hub: string | undefined, ns = "ns1", resourceName = ""): AzureDiagnostic =>
  ({ _key: name, kind: "azureDiagnosticSetting", name, resourceType, resourceName, eventHubNamespace: ns, ...(hub ? { eventHubName: hub } : {}), logs, logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" });
const bundle = (entities: Entity[]): CatalogBundle => ({
  schemaVersion: "0.1.2", generatedAt: "2026-01-10T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }, { id: "b", name: "B", kind: "splunkEnterprise" }],
  entities, edges: [],
}) as CatalogBundle;
const ENTRA = "microsoft.aadiam";

describe("Event hub coverage", () => {
  it("joins settings and inputs by namespace and hub: what is sent, which logs, who reads, and what is wrong", () => {
    const cat = new Catalog(withAzureSettings(bundle([
      hubInput("entra", "aad", { cg: "splunk", observed: { eventCount: 7000, lastSeen: "2026-01-09T23:00:00Z", dailyEvents: { counts: [900, 1000, 1100] },
        addOnErrors: { eventHub: { errors: 4 } } } }),
      hubInput("orphan", "nobody-sends", { index: "main" }),
      hubInput("off", "kv", { disabled: true }),
    ]), [
      setting("entra-to-splunk", ENTRA, ["SignInLogs", "AuditLogs"], "aad"),
      setting("kv", "Microsoft.KeyVault/vaults", ["AuditEvent"], "kv", "ns1", "kv-prod"),
      setting("storage", "Microsoft.Storage/storageAccounts", ["StorageRead"], "nobody-reads"),
      setting("elsewhere", "Microsoft.Web/sites", ["AppServiceHTTPLogs"], "aad", "ns2"),
    ]));
    const rows = eventHubCoverage(cat);
    const r = (k: string) => rows.find((x) => x.key === k)!;
    expect(rows.map((x) => [x.key, x.state])).toEqual([
      ["ns1/nobody-reads", "unread"],
      ["ns1/kv", "disabled"],
      ["ns2/aad", "otherNamespace"],
      ["ns1/nobody-sends", "noSender"],
      ["ns1/aad", "read"],
    ]);
    const aad = r("ns1/aad");
    expect(aad.settings.map((s) => s.name)).toEqual(["entra-to-splunk"]);
    expect(aad.categories).toEqual(["AuditLogs", "SignInLogs"]);
    expect(aad.logs.map((l) => l.id)).toEqual(expect.arrayContaining(["entra-signins", "entra-audit"]));
    expect(aad.consumerGroups).toEqual(["splunk"]);
    expect(aad.indexes).toEqual(["azure"]);
    expect(aad.perDay).toBe(1000);
    expect(aad.events).toBe(7000);
    expect(aad.issues.map((i) => i.issue)).toEqual(["addOnErrors"]);
    expect(aad.issues[0].message).toMatch(/4 checkpoint or partition/);
    expect(r("ns1/kv").resources).toEqual(["Key Vault kv-prod"]);
    expect(r("ns1/kv").logs.map((l) => l.id)).toEqual(["azure-keyvault"]);
    // A category no named log claims is one of the other resource logs.
    expect(r("ns2/aad").logs.map((l) => l.id)).toEqual(["azure-resource"]);
    // Read in another namespace: the reader shown is the one of ns1.
    expect(r("ns2/aad").readers.map((i) => i.namespace)).toEqual(["ns1"]);
    // Nothing imported sends to it; it lands in main with the $Default group.
    expect(r("ns1/nobody-sends").issues.map((i) => i.issue)).toEqual(["defaultConsumerGroup", "toMain"]);
    expect(hubCounts(rows)).toEqual({ hubs: 5, read: 2, unread: 3, withIssues: 2, noSender: 1 });
  });

  it("flags readers that share a consumer group, and hubs read twice", () => {
    const cat = new Catalog(bundle([
      hubInput("one", "aad", { cg: "splunk" }),
      hubInput("two", "aad", { cg: "splunk", instance: "b" }),
      hubInput("three", "aad", { cg: "other" }),
    ]));
    const [r] = eventHubCoverage(cat);
    // No settings imported: nothing says who sends, so it is simply read.
    expect(r.state).toBe("read");
    expect(r.issues.map((i) => i.issue)).toEqual(["sharedConsumerGroup", "readTwice"]);
    expect(r.issues[0].tone).toBe("critical");
    expect(r.issues[0].message).toMatch(/one \(a\), two \(b\)|mscs_azure_event_hub/);
    // Inputs of one stack the build could not tell apart are counted once.
    const twice = new Catalog(bundle([
      hubInput("x", "h", { cg: "a", observed: { eventCount: 50, eventHubShared: true } }),
      hubInput("y", "h", { cg: "b", observed: { eventCount: 50, eventHubShared: true } }),
      hubInput("z", "h", { cg: "c", instance: "b", observed: { eventCount: 40 } }),
    ]));
    expect(eventHubCoverage(twice)[0].events).toBe(90);
    // On one stack, the shared group is gone.
    expect(eventHubCoverage(cat, "b")[0].issues).toEqual([]);
  });

  it("says when a hub is silent, and when an input's add-on cannot sign in", () => {
    const cat = new Catalog(bundle([
      hubInput("quiet", "q", { cg: "s", observed: { eventCount: 10, lastSeen: "2026-01-05T00:00:00Z", addOnErrors: { auth: { errors: 12 } } } }),
    ]));
    const [r] = eventHubCoverage(cat);
    expect(r.issues.map((i) => [i.issue, i.tone])).toEqual([["addOnErrors", "critical"], ["silent", "critical"]]);
    expect(r.issues[1].message).toMatch(/Nothing since 2026-01-05 00:00 UTC/);
  });

  it("maps a category group to the logs of its resource type", () => {
    const g: AzureDiagnostic = { ...setting("kv", "Microsoft.KeyVault/vaults", ["audit"], "kv"), _key: "g", logGroups: ["audit"] };
    const cat = new Catalog(withAzureSettings(bundle([hubInput("kv", "kv", { cg: "s" })]), [g]));
    const [r] = eventHubCoverage(cat);
    expect(r.categories).toEqual(["audit"]);
    expect(r.logs.map((l) => l.id)).toEqual(["azure-keyvault"]);
  });

  it("sends every category to its own hub when the setting names none", () => {
    const cat = new Catalog(withAzureSettings(bundle([hubInput("si", "insights-logs-signinlogs", { cg: "s" })]),
      [setting("entra", ENTRA, ["SignInLogs", "AuditLogs"], undefined)]));
    const rows = eventHubCoverage(cat);
    expect(rows.map((x) => [x.hub, x.state])).toEqual([["insights-logs-auditlogs", "unread"], ["insights-logs-signinlogs", "read"]]);
    expect(rows[1].categories).toEqual(["SignInLogs"]);
  });

  it("says a hub another stack reads is read there, and keeps the imported settings in a one-stack view", () => {
    const b = withAzureSettings(bundle([hubInput("entra", "aad", { instance: "b" }), hubInput("x", "other", { instance: "a" })]), [setting("entra", ENTRA, ["SignInLogs"], "aad")]);
    const rows = eventHubCoverage(new Catalog(b), "a");
    const aad = rows.find((r) => r.hub === "aad")!;
    expect(aad.state).toBe("otherStack");
    expect(aad.readers.map((i) => i.instance)).toEqual(["b"]);
    expect(hubCounts(rows).read).toBe(2);
    // The stack picker at the top: the settings are no stack's own, so they stay.
    const scoped = scopedBundle(b, "a");
    expect(scoped.entities.some((e) => e.type === "azureDiagnosticSetting")).toBe(true);
    expect(scoped.entities.some((e) => e.type === "input" && e.instance === "b")).toBe(false);
  });
});
