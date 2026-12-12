import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { withAzureSettings, type AzureDiagnostic } from "./azureDiagnostics";
import {
  MS_CHECK, MS_LOGS, applyMicrosoftFindings, categoryCarries, microsoftCoverage, msAddOns, msCounts, msReport, msRetired,
  msScore, msSubscriptions, msTenants, relativeSecs, tenantCoverage,
} from "./microsoftCoverage";
import { CHECK_RULES } from "./checkRules";
import { CHECK_TITLES } from "./findings";
import { REMEDIES, sectionOf } from "./healthView";

const input = (name: string, service: string, p: Record<string, unknown> = {}, disabled = false, instance = "a", addOn = "x") =>
  ({
    id: `${instance}:input:${name}`, type: "input", name, product: "splunk", instance, disabled,
    properties: { microsoft: { service, addOn, settings: p.settings ?? {} }, ...p },
  }) as unknown as Entity;
const st = (name: string, observed?: Record<string, unknown>) =>
  ({ id: `a:sourcetype:${name}`, type: "sourcetype", name, product: "splunk", instance: "a", properties: observed ? { observed } : {} }) as unknown as Entity;
const index = (name: string, retentionDays: number) =>
  ({ id: `a:index:${name}`, type: "index", name, product: "splunk", instance: "a", properties: { retentionDays } }) as unknown as Entity;
const search = (name: string, type = "savedSearch", props: Record<string, unknown> = {}) =>
  ({ id: `a:${type}:${name}`, type, name, product: "splunk", instance: "a", properties: props }) as unknown as Entity;
const tenant = (id: string, props: Record<string, unknown> = {}) =>
  ({ id: `a:azureTenant:${id}`, type: "azureTenant", name: id, product: "splunk", instance: "a", properties: { tenantId: id, ...props } }) as unknown as Entity;
const setting = (name: string, resourceType: string, logs: string[], hub: string, resourceName = ""): AzureDiagnostic =>
  ({ _key: name, kind: "azureDiagnosticSetting", name, resourceType, resourceName, eventHubNamespace: "ns1", eventHubName: hub, logs, logsOff: [], metrics: [], otherDestinations: [], at: "2026-01-01" });

const bundle = (entities: Entity[], edges: Edge[] = [], generatedAt = "2026-01-10T00:00:00Z"): CatalogBundle => ({
  schemaVersion: "0.1.2", generatedAt, generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }, { id: "b", name: "B", kind: "splunkEnterprise" }],
  entities, edges,
}) as CatalogBundle;

const row = (c: ReturnType<typeof microsoftCoverage>, id: string) => c.rows.find((r) => r.log.id === id)!;
const issues = (c: ReturnType<typeof microsoftCoverage>, id: string) => row(c, id).issues.map((i) => i.issue);
const T1 = "11111111-1111-1111-1111-111111111111", T2 = "22222222-2222-2222-2222-222222222222";

describe("Microsoft cloud log coverage", () => {
  it("lists every log once, each with a priority and a retention", () => {
    expect(new Set(MS_LOGS.map((l) => l.id)).size).toBe(MS_LOGS.length);
    for (const l of MS_LOGS) expect(l.minRetentionDays, l.id).toBeGreaterThan(0);
  });

  it("collects a log through an enabled add-on input, with its sourcetype, data and searches", () => {
    const cat = new Catalog(bundle(
      [
        input("o365://audit", "Office 365 Management Activity (audit)", { sourcetype: "o365:management:activity", index: "o365" }),
        st("o365:management:activity", { eventCount: 1200, lastSeen: "2026-01-09T23:00:00Z", dailyEvents: { counts: [100, 200, 300] }, licenseMBPerDay: 2 }),
        index("o365", 365),
        search("O365 - Mailbox rule", "correlationSearch"),
        search("O365 report"),
      ],
      [
        { from: "a:correlationSearch:O365 - Mailbox rule", to: "a:sourcetype:o365:management:activity", type: "reads" },
        { from: "a:savedSearch:O365 report", to: "a:sourcetype:o365:management:activity", type: "reads" },
      ],
    ));
    const c = microsoftCoverage(cat);
    const r = row(c, "o365-audit");
    expect(r.state).toBe("collected");
    expect(r.sourcetypes).toEqual(["o365:management:activity"]);
    expect(r.indexes).toEqual(["o365"]);
    expect(r.events).toBe(1200);
    expect(r.perDay).toBe(200);
    expect(r.mbPerDay).toBe(2);
    expect(r.retentionDays).toBe(365);
    expect(r.searches.map((s) => s.name)).toEqual(["O365 - Mailbox rule", "O365 report"]);
    expect(r.detections).toBe(1);
    expect(r.issues.map((i) => i.issue)).toEqual(["noCim"]);
    // An input naming no content type counts for the whole audit log, not for DLP.
    expect(row(c, "o365-dlp").state).toBe("missing");
    expect(row(c, "mde-alerts").state).toBe("missing");
    expect(row(c, "mde-alerts").fix).toMatch(/Microsoft Security/);
  });

  it("checks Office 365 content types: some missing is partly collected; DLP.All is its own log", () => {
    const cat = new Catalog(bundle([
      input("o365://exchange", "Office 365 Management Activity (audit)", { settings: { content_type: "Audit.Exchange" } }),
      input("o365://dlp", "Office 365 Management Activity (audit)", { settings: { content_type: "DLP.All" } }),
    ]));
    const c = microsoftCoverage(cat);
    const audit = row(c, "o365-audit");
    expect(audit.state).toBe("partly");
    expect(audit.inputs.map((i) => i.name)).toEqual(["o365://exchange"]);
    expect(audit.parts.filter((p) => p.state === "read").map((p) => p.name)).toEqual(["Audit.Exchange"]);
    expect(audit.parts).toHaveLength(4);
    expect(row(c, "o365-dlp").state).toBe("collected");
  });

  it("flags silent logs, short retention and data in no CIM data model", () => {
    const cat = new Catalog(bundle([
      input("signins", "Entra ID sign-ins", { sourcetype: "azure:aad:signin", index: "short" }),
      st("azure:aad:signin", { eventCount: 10, lastSeen: "2026-01-05T00:00:00Z" }),
      index("short", 7),
    ]));
    const c = microsoftCoverage(cat);
    expect(issues(c, "entra-signins")).toEqual(["silent", "shortRetention", "noCim"]);
    expect(row(c, "entra-signins").issues[1].message).toMatch(/Kept 7 days; .* at least 90/);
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
    const settings = [
      setting("entra-to-splunk", "microsoft.aadiam", ["SignInLogs", "AuditLogs"], "entra"),
      setting("kv", "Microsoft.KeyVault/vaults", ["AuditEvent"], "nobody", "kv1"),
      setting("st", "Microsoft.Storage/storageAccounts/blobServices", ["StorageRead"], "nobody", "acct/default"),
    ];
    const cat = new Catalog(withAzureSettings(bundle([hub, st("mscs:azure:eventhub")]), settings));
    const c = microsoftCoverage(cat);
    expect(c.settingsImported).toBe(true);
    expect(c.hubInputs).toBe(1);
    const s = row(c, "entra-signins");
    // One of its four sign-in categories is sent: partly.
    expect(s.state).toBe("partly");
    expect(s.categories.map((x) => x.name)).toEqual(["SignInLogs"]);
    expect(s.parts.map((p) => `${p.name}:${p.state}`)).toEqual(["SignInLogs:read", "NonInteractiveUserSignInLogs:absent", "ServicePrincipalSignInLogs:absent", "ManagedIdentitySignInLogs:absent"]);
    expect(s.sourcetypes).toEqual(["mscs:azure:eventhub"]);
    expect(s.indexes).toEqual(["azure"]);
    expect(s.sharedSourcetype).toBe(true);
    expect(row(c, "entra-audit").state).toBe("collected");
    // Key Vault's AuditEvent is its own log.
    expect(row(c, "azure-keyvault").state).toBe("notRead");
    expect(row(c, "azure-resource").categories.map((x) => x.name)).toEqual(["StorageRead"]);
    expect(msCounts(c.rows).collected).toBe(1);
  });

  it("tells categories apart by resource type and prefix", () => {
    const log = (id: string) => MS_LOGS.find((l) => l.id === id)!;
    expect(categoryCarries(log("entra-audit"), "AuditLogs", "log", "microsoft.aadiam")).toBe(true);
    expect(categoryCarries(log("entra-audit"), "AuditLogs", "log", "microsoft.intune")).toBe(false);
    expect(categoryCarries(log("intune"), "AuditLogs", "log", "microsoft.intune")).toBe(true);
    expect(categoryCarries(log("mde-events"), "AdvancedHunting-DeviceProcessEvents", "log", undefined)).toBe(true);
    expect(categoryCarries(log("azure-resource"), "AdvancedHunting-DeviceProcessEvents", "log", undefined)).toBe(false);
    expect(categoryCarries(log("azure-resource"), "AppServiceHTTPLogs", "log", "Microsoft.Web/sites")).toBe(true);
    expect(categoryCarries(log("azure-metrics"), "AllMetrics", "metric", undefined)).toBe(true);
  });

  it("flags a log collected twice, and Event Hub inputs sharing a consumer group", () => {
    const hub = (n: string) => input(`mscs_azure_event_hub://${n}`, "Event Hubs", { settings: { event_hub_namespace: "ns1", event_hub_name: "entra", consumer_group: "$Default" } });
    const cat = new Catalog(withAzureSettings(bundle([
      hub("one"), hub("two"),
      input("signins", "Entra ID sign-ins"),
    ]), [setting("entra", "microsoft.aadiam", ["SignInLogs"], "entra")]));
    expect(issues(microsoftCoverage(cat), "entra-signins")).toEqual(["duplicate", "sharedConsumerGroup", "noCim"]);
  });

  it("finds the detections that need a log, collected or not", () => {
    const cat = new Catalog(bundle([
      search("Azure AD brute force", "correlationSearch", { search: "`azure_monitor_aad` category=SignInLogs | stats count by user" }),
      search("Mailbox forwarding", "correlationSearch", { search: "`o365_management_activity` Operation=Set-Mailbox" }),
      search("Not a detection", "savedSearch", { search: "`o365_management_activity`" }),
    ]));
    const c = microsoftCoverage(cat);
    expect(row(c, "entra-signins").needing.map((d) => d.name)).toEqual(["Azure AD brute force"]);
    expect(row(c, "o365-audit").needing.map((d) => d.name)).toEqual(["Mailbox forwarding"]);
    // Light (findings) leaves detections out.
    const light = new Catalog(bundle([search("x", "correlationSearch", { search: "`azure_monitor_aad`" })]));
    expect(row(microsoftCoverage(light, "", "", { light: true }), "entra-signins").needing).toEqual([]);
  });

  it("weighs coverage by priority", () => {
    const cat = new Catalog(bundle([input("signins", "Entra ID sign-ins")]));
    const rows = microsoftCoverage(cat).rows;
    const total = MS_LOGS.reduce((n, l) => n + ({ critical: 3, high: 2, medium: 1 })[l.priority], 0);
    expect(msScore(rows)).toBe(Math.round((3 / total) * 100));
  });

  it("covers each tenant through its inputs, directly or through their account, and its diagnostic settings", () => {
    const account = { id: "a:addOnAccount:prod", type: "addOnAccount", name: "prod", product: "splunk", instance: "a" } as unknown as Entity;
    const hub = input("mscs_azure_event_hub://entra", "Event Hubs", { settings: { event_hub_namespace: "ns1", event_hub_name: "entra" } });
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
    ), [setting("entra", "microsoft.aadiam", ["SignInLogs"], "entra")]));
    expect(msTenants(cat).map((t) => t.label)).toEqual([T2, "Contoso"]);
    const one = microsoftCoverage(cat, "", T1);
    expect(row(one, "o365-audit").state).toBe("collected");
    expect(row(one, "entra-signins").state).toBe("partly");
    expect(row(one, "m365d-incidents").state).toBe("missing");
    expect(one.unknownTenant).toBe(1);
    expect(one.unknownTenantCategories).toBe(0);
    const two = microsoftCoverage(cat, "", T2);
    expect(row(two, "m365d-incidents").state).toBe("collected");
    expect(row(two, "entra-signins").state).toBe("missing");
    const table = tenantCoverage(cat);
    expect(table.map((t) => [t.tenant.label, t.counts.collected + t.counts.partly])).toEqual([[T2, 1], ["Contoso", 2]]);

    // Findings on the tenants: critical logs missing.
    expect(applyMicrosoftFindings(cat)).toBe(2);
    const health = (id: string) => cat.byId.get(`a:azureTenant:${id}`)!.health!;
    expect(health(T1).status).toBe("critical");
    const check = health(T1).checks.find((c) => c.check === MS_CHECK)!;
    expect(check.message).toMatch(/Not collected: .*Entra ID audit logs \(critical, not collected\)/);
    // Applied again (the catalog shown again): replaced, not added twice.
    applyMicrosoftFindings(cat);
    expect(health(T1).checks.filter((c) => c.check === MS_CHECK)).toHaveLength(1);
    // The audit report: a header, then every log for all tenants and for each tenant.
    expect(msReport(cat)).toHaveLength(1 + 3 * MS_LOGS.length);
  });

  it("reads relative times as seconds before the run", () => {
    expect(relativeSecs("now")).toBe(0);
    expect(relativeSecs("")).toBe(0);
    expect(relativeSecs("@m")).toBe(0);
    expect(relativeSecs("-15m@m")).toBe(900);
    expect(relativeSecs("-2h")).toBe(7200);
    expect(relativeSecs("-1d@d")).toBe(86400);
    expect(relativeSecs("1700000000")).toBeUndefined();
  });

  it("flags a log that arrives late, and scheduled searches whose window misses late events", () => {
    const sched = (name: string, latestTime: string | undefined, extra: Record<string, unknown> = {}) =>
      search(name, "correlationSearch", { isScheduled: true, earliestTime: "-15m@m", latestTime, ...extra });
    const cat = new Catalog(bundle(
      [
        input("o365://audit", "Office 365 Management Activity (audit)", { sourcetype: "o365:management:activity", index: "o365" }),
        st("o365:management:activity", { eventCount: 10, lastSeen: "2026-01-09T23:00:00Z", ingestDelaySecs: 4 * 3600 }),
        sched("Ends now", undefined), sched("Ends 5 min back", "-5m@m"), sched("Ends 5 hours back", "-5h@h"),
        sched("Not scheduled", "now", { isScheduled: false }),
      ],
      ["Ends now", "Ends 5 min back", "Ends 5 hours back", "Not scheduled"].map((n) => ({ from: `a:correlationSearch:${n}`, to: "a:sourcetype:o365:management:activity", type: "reads" })),
    ));
    const r = row(microsoftCoverage(cat), "o365-audit");
    expect(r.delaySecs).toBe(4 * 3600);
    expect(r.issues.map((i) => i.issue)).toEqual(expect.arrayContaining(["late", "searchesMissLate"]));
    expect(r.lateSearches.map((e) => e.name).sort()).toEqual(["Ends 5 min back", "Ends now"]);
    expect(r.issues.find((i) => i.issue === "searchesMissLate")!.message).toMatch(/latest to -240m@m/);
  });

  it("shows the errors the add-on logged for a log's inputs, auth stopping collection", () => {
    const cat = new Catalog(bundle([
      input("o365://audit", "Office 365 Management Activity (audit)", { observed: { addOnErrors: { auth: { errors: 120 }, throttled: { errors: 3 } } } }),
    ]));
    const r = row(microsoftCoverage(cat), "o365-audit");
    expect(r.addOnErrors).toEqual({ auth: 120, throttled: 3 });
    expect(r.issues[0].message).toMatch(/120 authentication, 3 throttling\. Authentication or permission errors stop collection/);
  });

  it("registers the finding like every other check", () => {
    expect(CHECK_TITLES[MS_CHECK]).toBeTruthy();
    expect(CHECK_RULES[MS_CHECK].appliesTo).toEqual(["azureTenant"]);
    expect(REMEDIES[MS_CHECK]).toBeDefined();
    expect(sectionOf(MS_CHECK)).toBe("data");
    expect(CHECK_TITLES.addOnErrors).toBeTruthy();
    expect(sectionOf("addOnErrors")).toBe("data");
  });

  it("lists subscriptions with their activity log, and add-ons with versions and retirements", () => {
    const sub = (id: string) => ({ id: `a:azureSubscription:${id}`, type: "azureSubscription", name: id, product: "splunk", instance: "a" }) as unknown as Entity;
    const app = (name: string, instance: string, version: string, splunkbase?: Record<string, unknown>) =>
      ({ id: `${instance}:app:${name}`, type: "app", name, product: "splunk", instance, properties: { version, ...(splunkbase ? { splunkbase } : {}) } }) as unknown as Entity;
    const cat = new Catalog(bundle(
      [
        tenant(T1), sub("s1"), sub("s2"),
        input("audit", "Azure activity log"),
        input("metrics", "Azure Monitor metrics"),
        input("trace", "Exchange Online message trace", {}, false, "a", "Splunk Add-on for Microsoft Office 365"),
        input("aad", "Entra ID sign-ins", {}, false, "a", "Splunk Add-on for Microsoft Azure"),
        app("Splunk_TA_microsoft-cloudservices", "a", "5.4.0", { updateAvailable: true, latestVersion: "5.5.0" }),
        app("Splunk_TA_microsoft-cloudservices", "b", "5.3.0"),
        app("TA-MS-AAD", "a", "4.0.0"),
      ],
      [
        { from: "a:input:audit", to: "a:azureSubscription:s1", type: "uses" },
        { from: "a:input:metrics", to: "a:azureSubscription:s2", type: "uses" },
        { from: "a:azureSubscription:s1", to: `a:azureTenant:${T1}`, type: "memberOf" },
      ],
    ));
    const subs = msSubscriptions(cat);
    expect(subs.map((s) => [s.entity.name, s.activityLog, s.tenants.join()])).toEqual([["s1", "collected", T1], ["s2", "missing", ""]]);
    const addOns = msAddOns(cat);
    const mscs = addOns.find((a) => a.folder === "Splunk_TA_microsoft-cloudservices")!;
    expect(mscs.problems.join(" ")).toMatch(/Splunkbase has version 5\.5\.0.*Versions differ across stacks/);
    expect(addOns.find((a) => a.folder === "TA-MS-AAD")!.problems.join(" ")).toMatch(/Not supported by Splunk/);
    const retired = msRetired(cat).map((r) => r.input.name);
    expect(retired.sort()).toEqual(["aad", "trace"]);
    expect(row(microsoftCoverage(cat), "o365-trace").issues.map((i) => i.issue)).toEqual(["retiredApi"]);
  });
});
