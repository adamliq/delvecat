import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { withAzureSettings, type AzureDiagnostic } from "./azureDiagnostics";
import { MS_LOGS, microsoftCoverage, msCounts, msTenants, tenantCoverage } from "./microsoftCoverage";

const input = (name: string, service: string, p: Record<string, unknown> = {}, disabled = false, instance = "a") =>
  ({
    id: `${instance}:input:${name}`, type: "input", name, product: "splunk", instance, disabled,
    properties: { microsoft: { service, addOn: "x", settings: p.settings ?? {} }, ...p },
  }) as unknown as Entity;
const st = (name: string, eventCount?: number) =>
  ({ id: `a:sourcetype:${name}`, type: "sourcetype", name, product: "splunk", instance: "a", properties: eventCount === undefined ? {} : { observed: { eventCount } } }) as unknown as Entity;
const search = (name: string, type = "savedSearch", props: Record<string, unknown> = {}) =>
  ({ id: `a:${type}:${name}`, type, name, product: "splunk", instance: "a", properties: props }) as unknown as Entity;

const bundle = (entities: Entity[], edges: Edge[] = []): CatalogBundle => ({
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }, { id: "b", name: "B", kind: "splunkEnterprise" }],
  entities, edges,
}) as CatalogBundle;

const row = (c: ReturnType<typeof microsoftCoverage>, id: string) => c.rows.find((r) => r.log.id === id)!;

describe("Microsoft cloud log coverage", () => {
  it("lists every log once, each in a known group", () => {
    expect(new Set(MS_LOGS.map((l) => l.id)).size).toBe(MS_LOGS.length);
  });

  it("collects a log through an enabled add-on input, with its sourcetype, data and searches", () => {
    const cat = new Catalog(bundle(
      [
        input("o365://audit", "Office 365 Management Activity (audit)", { sourcetype: "o365:management:activity", index: "o365" }),
        st("o365:management:activity", 1200),
        search("O365 - Mailbox rule", "correlationSearch"),
        search("O365 report"),
      ],
      [
        { from: "a:correlationSearch:O365 - Mailbox rule", to: "a:sourcetype:o365:management:activity", type: "reads" },
        { from: "a:savedSearch:O365 report", to: "a:sourcetype:o365:management:activity", type: "reads" },
      ],
    ));
    const r = row(microsoftCoverage(cat), "o365-audit");
    expect(r.state).toBe("collected");
    expect(r.sourcetypes).toEqual(["o365:management:activity"]);
    expect(r.indexes).toEqual(["o365"]);
    expect(r.events).toBe(1200);
    expect(r.searches.map((s) => s.name)).toEqual(["O365 - Mailbox rule", "O365 report"]);
    expect(r.detections).toBe(1);
    expect(row(microsoftCoverage(cat), "mde-alerts").state).toBe("missing");
    expect(row(microsoftCoverage(cat), "mde-alerts").fix).toMatch(/Microsoft Security/);
  });

  it("says when the only input is disabled, and filters by stack", () => {
    const cat = new Catalog(bundle([
      input("signins", "Entra ID sign-ins", {}, true),
      input("signins-b", "Entra ID sign-ins", {}, false, "b"),
    ]));
    expect(row(microsoftCoverage(cat, "a"), "entra-signins").state).toBe("disabled");
    expect(row(microsoftCoverage(cat, "b"), "entra-signins").state).toBe("collected");
    expect(row(microsoftCoverage(cat), "entra-signins").state).toBe("partly");
  });

  it("collects through diagnostic categories an Event Hub input reads, and flags those not read", () => {
    const hub = input("mscs_azure_event_hub://entra", "Event Hubs", {
      sourcetype: "mscs:azure:eventhub", index: "azure",
      settings: { event_hub_namespace: "ns1", event_hub_name: "entra" },
    });
    const settings: AzureDiagnostic[] = [
      { _key: "1", kind: "azureDiagnosticSetting", name: "entra-to-splunk", resourceType: "microsoft.aadiam", resourceName: "", eventHubNamespace: "ns1", eventHubName: "entra", logs: ["SignInLogs", "AuditLogs"], logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" },
      { _key: "2", kind: "azureDiagnosticSetting", name: "kv", resourceType: "Microsoft.KeyVault/vaults", resourceName: "kv1", eventHubNamespace: "ns1", eventHubName: "nobody", logs: ["AuditEvent"], logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" },
    ];
    const cat = new Catalog(withAzureSettings(bundle([hub, st("mscs:azure:eventhub")]), settings));
    const c = microsoftCoverage(cat);
    expect(c.settingsImported).toBe(true);
    expect(c.hubInputs).toBe(1);
    const s = row(c, "entra-signins");
    expect(s.state).toBe("collected");
    expect(s.categories.map((x) => x.name)).toEqual(["SignInLogs"]);
    expect(s.sourcetypes).toEqual(["mscs:azure:eventhub"]);
    expect(s.indexes).toEqual(["azure"]);
    expect(s.sharedSourcetype).toBe(true);
    expect(row(c, "entra-audit").state).toBe("collected");
    // Key Vault's AuditEvent is a resource log, sent to a hub no input reads.
    const res = row(c, "azure-resource");
    expect(res.categories.map((x) => x.name)).toEqual(["AuditEvent"]);
    expect(res.state).toBe("notRead");
    expect(msCounts(c.rows).collected).toBe(2);
  });

  it("covers each tenant through its inputs, directly or through their account, and its diagnostic settings", () => {
    const T1 = "11111111-1111-1111-1111-111111111111", T2 = "22222222-2222-2222-2222-222222222222";
    const tenant = (id: string, props: Record<string, unknown> = {}) =>
      ({ id: `a:azureTenant:${id}`, type: "azureTenant", name: id, product: "splunk", instance: "a", properties: { tenantId: id, ...props } }) as unknown as Entity;
    const account = { id: "a:addOnAccount:prod", type: "addOnAccount", name: "prod", product: "splunk", instance: "a" } as unknown as Entity;
    const hub = input("mscs_azure_event_hub://entra", "Event Hubs", { settings: { event_hub_namespace: "ns1", event_hub_name: "entra" } });
    const settings: AzureDiagnostic[] = [
      { _key: "1", kind: "azureDiagnosticSetting", name: "entra", resourceType: "microsoft.aadiam", resourceName: "", eventHubNamespace: "ns1", eventHubName: "entra", logs: ["SignInLogs"], logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" },
    ];
    const cat = new Catalog(withAzureSettings(bundle(
      [
        tenant(T1, { tenantName: "Contoso" }), tenant(T2), account, hub,
        input("o365://audit", "Office 365 Management Activity (audit)"),
        input("defender://inc", "Microsoft 365 Defender incidents"),
        input("orphan://x", "Defender for Endpoint alerts"),
      ],
      [
        { from: "a:input:o365://audit", to: `a:azureTenant:${T1}`, type: "uses" },
        { from: "a:input:defender://inc", to: "a:addOnAccount:prod", type: "uses" },
        { from: "a:addOnAccount:prod", to: `a:azureTenant:${T2}`, type: "uses" },
        { from: "a:input:mscs_azure_event_hub://entra", to: `a:azureTenant:${T1}`, type: "uses" },
      ],
    ), settings));
    expect(msTenants(cat).map((t) => t.label)).toEqual(["22222222-2222-2222-2222-222222222222", "Contoso"]);
    const one = microsoftCoverage(cat, "", T1);
    expect(row(one, "o365-audit").state).toBe("collected");
    expect(row(one, "entra-signins").state).toBe("collected");
    expect(row(one, "m365d-incidents").state).toBe("missing");
    expect(one.unknownTenant).toBe(1);
    expect(one.unknownTenantCategories).toBe(0);
    const two = microsoftCoverage(cat, "", T2);
    expect(row(two, "m365d-incidents").state).toBe("collected");
    expect(row(two, "entra-signins").state).toBe("missing");
    const table = tenantCoverage(cat);
    expect(table.map((t) => [t.tenant.label, t.counts.collected])).toEqual([[T2, 1], ["Contoso", 2]]);
  });
});
