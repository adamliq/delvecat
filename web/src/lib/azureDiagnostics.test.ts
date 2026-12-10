import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { EntitySearch, FACETS } from "./search";
import { findings } from "./findings";
import { withTenantNames } from "./azureTenants";
import {
  azureEntities, azureStore, withAzureSettings, checkInputs, checkSetting, hubInputs, hubsOf, namespaceName, parseDiagnosticSettings, parseSettingId,
  resourceLabel, settingStatus, type AzureDiagnostic,
} from "./azureDiagnostics";

const KEYVAULT = {
  id: "/subscriptions/1111-2222/resourceGroups/rg-keyvaultlog/providers/Microsoft.KeyVault/vaults/kvmgt/providers/microsoft.insights/diagnosticSettings/keyvaultlogs",
  name: "keyvaultlogs",
  type: "Microsoft.Insights/diagnosticSettings",
  properties: {
    logs: [
      { category: "AuditEvent", categoryGroup: null, enabled: true, retentionPolicy: { days: 0, enabled: false } },
      { category: "AzurePolicyEvaluationDetails", categoryGroup: null, enabled: true, retentionPolicy: { days: 0, enabled: false } },
    ],
    metrics: [{ category: "AllMetrics", enabled: true, retentionPolicy: { days: 0, enabled: false } }],
    eventHubAuthorizationRuleId: "/subscriptions/1111-2222/resourceGroups/rg-eh/providers/Microsoft.EventHub/namespaces/acme-eh/authorizationrules/RootManageSharedAccessKey",
    eventHubName: "keyvault-logs",
    workspaceId: null,
    logAnalyticsDestinationType: null,
    storageAccountId: null,
    marketplacePartnerId: null,
    serviceBusRuleId: null,
  },
};

const input = (name: string, settings: Record<string, string>, extra: Partial<Entity> = {}): Entity => ({
  id: `acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_event_hub://${name}`,
  type: "input",
  name: `mscs_azure_event_hub://${name}`,
  instance: "acme",
  product: "splunk",
  properties: { kind: "mscs_azure_event_hub", index: "azure", sourcetype: "mscs:azure:eventhub", microsoft: { service: "Event Hubs", settings } },
  ...extra,
} as Entity);

const saved = (text: string): AzureDiagnostic[] =>
  parseDiagnosticSettings(text).settings.map((s) => ({ ...s, at: "2026-12-06T00:00:00Z" }));

describe("reading a diagnostic setting", () => {
  it("keeps names only: no subscription id, no full ids", () => {
    const { settings, problems } = parseDiagnosticSettings(JSON.stringify(KEYVAULT));
    expect(problems).toEqual([]);
    const [s] = settings;
    expect(s).toMatchObject({
      name: "keyvaultlogs",
      resourceType: "Microsoft.KeyVault/vaults",
      resourceName: "kvmgt",
      resourceGroup: "rg-keyvaultlog",
      eventHubNamespace: "acme-eh",
      eventHubName: "keyvault-logs",
      authorizationRule: "RootManageSharedAccessKey",
      logs: ["AuditEvent", "AzurePolicyEvaluationDetails"],
      logsOff: [],
      metrics: ["AllMetrics"],
      otherDestinations: [],
    });
    expect(s._key).toMatch(/^azdiag-[0-9a-f]{16}$/);
    expect(JSON.stringify(s)).not.toMatch(/1111-2222|subscriptions|rg-eh/);
    expect(resourceLabel(s.resourceType)).toBe("Key Vault");
  });

  it("reads a list, and az monitor diagnostic-settings list ({ value: [...] })", () => {
    const two = [KEYVAULT, { ...KEYVAULT, name: "second", id: KEYVAULT.id.replace(/keyvaultlogs$/, "second") }];
    expect(parseDiagnosticSettings(JSON.stringify(two)).settings).toHaveLength(2);
    expect(parseDiagnosticSettings(JSON.stringify({ value: two })).settings.map((s) => s.name)).toEqual(["keyvaultlogs", "second"]);
  });

  it("the same setting imported again has the same key (it replaces the first)", () => {
    const a = parseDiagnosticSettings(JSON.stringify(KEYVAULT)).settings[0];
    const b = parseDiagnosticSettings(JSON.stringify({ ...KEYVAULT, properties: { ...KEYVAULT.properties, eventHubName: "other" } })).settings[0];
    expect(a._key).toBe(b._key);
  });

  it("knows Entra ID, the activity log and nested resources", () => {
    expect(parseSettingId("/providers/microsoft.aadiam/diagnosticSettings/entra-to-eh")).toEqual({ resourceType: "microsoft.aadiam", resourceName: "" });
    expect(parseSettingId("/subscriptions/x/providers/microsoft.insights/diagnosticSettings/activity")).toEqual({ resourceType: "Subscription", resourceName: "", resourceGroup: undefined });
    expect(parseSettingId("/subscriptions/x/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct/blobServices/default/providers/microsoft.insights/diagnosticSettings/blob")).toEqual({
      resourceType: "Microsoft.Storage/storageAccounts/blobServices", resourceName: "acct/default", resourceGroup: "rg",
    });
    expect(parseSettingId("not an id")).toBeNull();
  });

  it("refuses text with a key or a connection string, and says what it could not read", () => {
    const withKey = JSON.stringify({ ...KEYVAULT, cs: "Endpoint=sb://acme-eh.servicebus.windows.net/;SharedAccessKeyName=x;SharedAccessKey=abc=" });
    const r = parseDiagnosticSettings(withKey);
    expect(r.settings).toEqual([]);
    expect(r.problems[0]).toMatch(/key or a connection string/);
    expect(parseDiagnosticSettings("{ nope").problems[0]).toMatch(/Not valid JSON/);
    expect(parseDiagnosticSettings(JSON.stringify({ name: "x" })).problems[0]).toMatch(/not a diagnostic setting/);
    expect(parseDiagnosticSettings(JSON.stringify({ name: "x", properties: { logs: [] } })).problems[0]).toMatch(/which resource/);
  });

  it("keeps categories switched off apart, and other destinations by kind only", () => {
    const s = parseDiagnosticSettings(JSON.stringify({
      ...KEYVAULT,
      properties: { ...KEYVAULT.properties, logs: [{ categoryGroup: "allLogs", enabled: true }, { category: "AuditEvent", enabled: false }], workspaceId: "/subscriptions/1111-2222/x/workspaces/law" },
    })).settings[0];
    expect(s.logs).toEqual(["allLogs"]);
    expect(s.logsOff).toEqual(["AuditEvent"]);
    expect(s.otherDestinations).toEqual(["Log Analytics workspace"]);
    expect(JSON.stringify(s)).not.toMatch(/law|1111/);
  });
});

describe("the event hubs a setting sends to", () => {
  it("its own hub, or one per category when it names none", () => {
    const [s] = saved(JSON.stringify(KEYVAULT));
    expect(hubsOf(s)).toEqual([{ namespace: "acme-eh", hub: "keyvault-logs", perCategory: false }]);
    const { eventHubName: _, ...noName } = s;
    expect(hubsOf(noName).map((h) => h.hub)).toEqual(["insights-logs-auditevent", "insights-logs-azurepolicyevaluationdetails", "insights-metrics-pt1m"]);
    expect(hubsOf({ ...s, eventHubNamespace: undefined })).toEqual([]);
  });

  it("namespace short names", () => {
    expect(namespaceName("acme-eh.servicebus.windows.net")).toBe("acme-eh");
    expect(namespaceName("sb://Acme-EH.servicebus.usgovcloudapi.net/")).toBe("acme-eh");
    expect(namespaceName("acme-eh")).toBe("acme-eh");
  });
});

describe("aligning settings with the add-on's Event Hub inputs", () => {
  const [kv] = saved(JSON.stringify(KEYVAULT));
  const inputs = hubInputs([
    input("kv", { event_hub_namespace: "acme-eh.servicebus.windows.net", event_hub_name: "keyvault-logs", consumer_group: "splunk" }),
    input("kv_old", { event_hub_namespace: "acme-eh.servicebus.windows.net", event_hub_name: "keyvault-logs", consumer_group: "splunk" }, { disabled: true }),
    input("signins", { event_hub_namespace: "acme-eh.servicebus.windows.net", event_hub_name: "aad-signins" }),
    input("signins2", { event_hub_namespace: "acme-eh.servicebus.windows.net", event_hub_name: "aad-signins" }),
    input("other_ns", { event_hub_namespace: "prod-eh.servicebus.windows.net", event_hub_name: "nsg-flows" }),
    { ...input("not_eh", {}), properties: { kind: "monitor" } } as Entity,
  ]);

  it("finds the add-on's Event Hub inputs", () => {
    expect(inputs.map((i) => i.name)).toEqual(["signins", "signins2", "kv", "kv_old", "other_ns"]);
    expect(inputs.find((i) => i.name === "kv")).toMatchObject({ namespace: "acme-eh", hub: "keyvault-logs", consumerGroup: "splunk", index: "azure" });
  });

  it("read by an enabled input", () => {
    const c = checkSetting(kv, inputs);
    expect(c).toHaveLength(1);
    expect(c[0].status).toBe("read");
    expect(c[0].inputs.map((i) => i.name)).toEqual(["kv", "kv_old"]);
  });

  it("only a disabled input, the hub in another namespace, nobody, or no event hub at all", () => {
    expect(settingStatus(checkSetting(kv, inputs.filter((i) => i.name !== "kv")))).toBe("disabled");
    const nsg = { ...kv, eventHubName: "nsg-flows" };
    const other = checkSetting(nsg, inputs);
    expect(other[0].status).toBe("otherNamespace");
    expect(other[0].inputs.map((i) => i.namespace)).toEqual(["prod-eh"]);
    expect(settingStatus(checkSetting({ ...kv, eventHubName: "nothing-here" }, inputs))).toBe("unread");
    expect(settingStatus(checkSetting({ ...kv, eventHubNamespace: undefined, eventHubName: undefined }, inputs))).toBe("noEventHub");
  });

  it("per-category hubs: the worst one decides", () => {
    const { eventHubName: _, ...perCategory } = kv;
    const withAudit = hubInputs([input("audit", { event_hub_namespace: "acme-eh", event_hub_name: "insights-logs-auditevent" })]);
    const checks = checkSetting(perCategory as AzureDiagnostic, withAudit);
    expect(checks.map((c) => c.status)).toEqual(["read", "unread", "unread"]);
    expect(settingStatus(checks)).toBe("unread");
  });

  it("each input: the settings that feed it, and enabled inputs sharing a consumer group", () => {
    const rows = checkInputs(inputs, [kv]);
    const by = (n: string) => rows.find((r) => r.input.name === n)!;
    expect(by("kv").settings.map((s) => s.name)).toEqual(["keyvaultlogs"]);
    expect(by("kv").sharedWith).toEqual([]); // kv_old is disabled
    expect(by("signins").settings).toEqual([]);
    expect(by("signins").sharedWith.map((i) => i.name)).toEqual(["signins2"]); // both $Default
  });
});

describe("checking many settings against many inputs", () => {
  // What the lookups must give: every input compared with every hub, as written plainly.
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  const readers = (inputs: ReturnType<typeof hubInputs>, ns: string, hub: string) =>
    inputs.filter((i) => same(i.namespace, namespaceName(ns)) && same(i.hub, hub));

  it("gives the same answers as comparing each input with each hub, in the same order", () => {
    let seed = 11;
    const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
    const NS = ["acme-eh", "ACME-EH", "prod-eh", "test-eh"];
    const HUBS = ["kv-logs", "KV-Logs", "aad", "insights-logs-auditevent", "insights-metrics-pt1m", "nsg"];
    const inputs = hubInputs(Array.from({ length: 120 }, (_, i) => input(`in${i}`, {
      event_hub_namespace: `${NS[rnd(4)]}.servicebus.windows.net`, event_hub_name: HUBS[rnd(6)], ...(rnd(3) ? {} : { consumer_group: rnd(2) ? "splunk" : "SPLUNK" }),
    }, { disabled: rnd(5) === 0 })));
    const settings: AzureDiagnostic[] = Array.from({ length: 80 }, (_, i) => ({
      ...saved(JSON.stringify(KEYVAULT))[0], _key: `azdiag-${i}`, name: `s${i}`,
      eventHubNamespace: rnd(6) ? NS[rnd(4)] : undefined,
      eventHubName: rnd(2) ? HUBS[rnd(6)] : undefined,
      logs: rnd(5) ? ["AuditEvent", "SignInLogs"].slice(0, 1 + rnd(2)) : [],
      metrics: rnd(2) ? ["AllMetrics"] : [],
    }));
    for (const s of settings) {
      for (const c of checkSetting(s, inputs)) {
        if (c.status === "noEventHub") continue;
        const exact = readers(inputs, c.namespace, c.hub);
        const on = exact.filter((i) => !i.disabled);
        const expected = c.status === "nothingEnabled" ? exact
          : on.length ? [...on, ...exact.filter((i) => i.disabled)]
          : exact.length ? exact
          : inputs.filter((i) => same(i.hub, c.hub));
        expect(c.inputs.map((i) => i.id)).toEqual(expected.map((i) => i.id));
      }
    }
    const cg = (i: (typeof inputs)[number]) => (i.consumerGroup ?? "$Default").toLowerCase();
    for (const row of checkInputs(inputs, settings)) {
      const { input: i } = row;
      expect(row.settings.map((s) => s._key)).toEqual(settings
        .filter((s) => hubsOf(s).some((h) => same(namespaceName(h.namespace), i.namespace) && same(h.hub, i.hub))).map((s) => s._key));
      expect(row.sharedWith.map((o) => o.id)).toEqual(i.disabled ? [] : inputs
        .filter((o) => o !== i && !o.disabled && same(o.namespace, i.namespace) && same(o.hub, i.hub) && cg(o) === cg(i)).map((o) => o.id));
    }
  });

  it("checks a thousand settings against three thousand inputs quickly", () => {
    const inputs = hubInputs(Array.from({ length: 3000 }, (_, i) => input(`in${i}`, {
      event_hub_namespace: `ns${i % 30}.servicebus.windows.net`, event_hub_name: `hub-${i % 1200}`,
    })));
    const settings: AzureDiagnostic[] = Array.from({ length: 1000 }, (_, i) => ({
      ...saved(JSON.stringify(KEYVAULT))[0], _key: `azdiag-${i}`, name: `s${i}`, eventHubNamespace: `ns${i % 30}`,
      eventHubName: i % 2 ? `hub-${i % 1500}` : undefined, logs: Array.from({ length: 8 }, (_, k) => `Cat${k}`), metrics: ["AllMetrics"],
    }));
    const t = performance.now();
    settings.forEach((s) => checkSetting(s, inputs));
    checkInputs(inputs, settings);
    expect(performance.now() - t).toBeLessThan(500);
  });
});

describe("kept in the app's KV store", () => {
  it("lists only diagnostic settings, saves in batches, removes only its own documents", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const docs = saved(JSON.stringify(KEYVAULT));
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "alice" } }] }));
      if (!init?.method) return new Response(JSON.stringify([...docs, { _key: "current", generation: "g1" }]));
      return new Response("[]");
    };
    const store = azureStore(fetchFn);
    expect((await store.list()).map((d) => d.name)).toEqual(["keyvaultlogs"]);
    expect(decodeURIComponent(calls[0].url)).toContain('query={"kind":"azureDiagnosticSetting"}');
    const out = await store.save(parseDiagnosticSettings(JSON.stringify(KEYVAULT)).settings);
    expect(out[0].by).toBe("alice");
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(post.url).toContain("delvecat_catalog/batch_save");
    expect(JSON.parse(String(post.init!.body))[0]).toMatchObject({ kind: "azureDiagnosticSetting", name: "keyvaultlogs" });
    await expect(store.remove("current")).rejects.toThrow(/Not an imported/);
    await store.remove(docs[0]._key);
    expect(calls.at(-1)!.init?.method).toBe("DELETE");
  });

  it("says who may import when the write is refused", async () => {
    const store = azureStore(async (url) => (url.includes("current-context") ? new Response("{}") : new Response("", { status: 403 })));
    await expect(store.save(parseDiagnosticSettings(JSON.stringify(KEYVAULT)).settings)).rejects.toThrow(/delvecat_publisher/);
  });
});

describe("categories switched on and off", () => {
  const mixed = {
    ...KEYVAULT,
    properties: {
      ...KEYVAULT.properties,
      logs: [
        { category: "AuditEvent", enabled: true },
        { category: "AzurePolicyEvaluationDetails", enabled: false },
        { category: null, categoryGroup: "allLogs", enabled: "false" },
        { categoryGroup: "audit", enabled: "True" },
        { category: "Other" },
      ],
      metrics: [{ category: "AllMetrics", enabled: false }],
    },
  };

  it("keeps which log and metric categories are on and off, and which are groups", () => {
    const [s] = parseDiagnosticSettings(JSON.stringify(mixed)).settings;
    expect(s.logs).toEqual(["AuditEvent", "audit", "Other"]);
    expect(s.logsOff).toEqual(["AzurePolicyEvaluationDetails", "allLogs"]);
    expect(s.logGroups).toEqual(["allLogs", "audit"]);
    expect(s.metrics).toEqual([]);
    expect(s.metricsOff).toEqual(["AllMetrics"]);
  });

  it("the same setting imported again with other categories replaces the first", () => {
    const [a] = parseDiagnosticSettings(JSON.stringify(KEYVAULT)).settings;
    const [b] = parseDiagnosticSettings(JSON.stringify(mixed)).settings;
    expect(b._key).toBe(a._key);
  });

  it("with every category off it sends nothing: no input reads it, whatever reads the hub", () => {
    const allOff = { ...KEYVAULT, properties: { ...KEYVAULT.properties, eventHubName: "aad-signins", logs: KEYVAULT.properties.logs.map((l) => ({ ...l, enabled: false })), metrics: [{ category: "AllMetrics", enabled: false }] } };
    const [s] = saved(JSON.stringify(allOff));
    const eh = input("prod_signins", { event_hub_namespace: "acme-eh", event_hub_name: "aad-signins" });
    const checks = checkSetting(s, hubInputs([eh]));
    expect(settingStatus(checks)).toBe("nothingEnabled");
    const { entities, edges } = azureEntities({ instances: [{ id: "acme", name: "Acme", kind: "splunkEnterprise" }], entities: [eh] }, [s]);
    // Nothing feeds the input; the setting is only set to send to the hub, which the input reads.
    const set = "acme:azureDiagnosticSetting:rg-keyvaultlog/kvmgt/keyvaultlogs";
    const hub = "acme:azureEventHub:acme-eh/aad-signins";
    expect(edges.filter((x) => x.to === eh.id)).toEqual([]);
    expect(edges.filter((x) => x.to === hub)).toEqual([
      { from: set, to: hub, type: "uses" },
      { from: eh.id, to: hub, type: "reads", origin: "inferred" },
    ]);
    expect(entities.find((e) => e.id === hub)!.properties).toMatchObject({ azureStatus: "Read by Splunk", readBy: ["prod_signins"], sentBy: ["keyvaultlogs"] });
    expect(entities[0].health?.checks[0].status).toBe("warning");
    expect(entities[0].properties).toMatchObject({
      azureStatus: "No category enabled",
      logCategories: [],
      logCategoriesOff: ["AuditEvent", "AzurePolicyEvaluationDetails"],
      metricCategories: [],
      metricCategoriesOff: ["AllMetrics"],
    });
    expect(entities[0].description).toMatch(/switched off: AuditEvent, AzurePolicyEvaluationDetails, AllMetrics/);
  });

  it("per-category hubs only for the categories switched on", () => {
    const [s] = saved(JSON.stringify({ ...mixed, properties: { ...mixed.properties, eventHubName: undefined } }));
    expect(hubsOf(s).map((h) => h.hub)).toEqual(["insights-logs-auditevent", "insights-logs-audit", "insights-logs-other"]);
  });
});

describe("in the catalog", () => {
  const eh = input("prod_signins", { event_hub_namespace: "acme-eh.servicebus.windows.net", event_hub_name: "aad-signins", consumer_group: "$Default" });
  const ENTRA = { id: "/providers/microsoft.aadiam/diagnosticSettings/to-splunk", name: "to-splunk", properties: { logs: [{ category: "SignInLogs", enabled: true }], eventHubAuthorizationRuleId: KEYVAULT.properties.eventHubAuthorizationRuleId, eventHubName: "aad-signins" } };
  const settings = saved(JSON.stringify([KEYVAULT, ENTRA]));
  const bundle = () => withContentKey({
    schemaVersion: "0.2",
    generatedAt: "2026-12-06T00:00:00Z",
    instances: [{ id: "acme", name: "Acme", kind: "splunkEnterprise" }],
    entities: [eh, { id: "acme:index:main", type: "index", name: "main", instance: "acme", product: "splunk" } as Entity],
    edges: [{ from: eh.id, to: "acme:index:main", type: "feeds" }],
  } as never, "g1:abc");

  it("each setting is an object, linked to the inputs that read its hub", () => {
    const { entities, edges } = azureEntities(bundle(), settings);
    const rows = entities.filter((e) => e.type === "azureDiagnosticSetting").map((e) => [e.id, e.displayName, (e.properties as { azureStatus: string }).azureStatus]);
    expect(rows).toHaveLength(2);
    expect(rows).toEqual(expect.arrayContaining([
      ["acme:azureDiagnosticSetting:rg-keyvaultlog/kvmgt/keyvaultlogs", "keyvaultlogs (kvmgt)", "No input reads it"],
      ["acme:azureDiagnosticSetting:Entra ID (tenant)/to-splunk", "to-splunk (Entra ID (tenant))", "Read by Splunk"],
    ]));
    const entra = "acme:azureDiagnosticSetting:Entra ID (tenant)/to-splunk";
    const kv = "acme:azureDiagnosticSetting:rg-keyvaultlog/kvmgt/keyvaultlogs";
    const own = edges.filter((x) => x.from === entra || x.from === kv);
    expect(own).toHaveLength(6);
    expect(own).toEqual(expect.arrayContaining([
      { from: entra, to: eh.id, type: "feeds", origin: "inferred" },
      // Each setting sends to its event hub, and is a member of its resource group and type.
      { from: entra, to: "acme:azureEventHub:acme-eh/aad-signins", type: "feeds" },
      { from: entra, to: "acme:azureResourceType:microsoft.aadiam", type: "memberOf" },
      { from: kv, to: "acme:azureEventHub:acme-eh/keyvault-logs", type: "feeds" },
      { from: kv, to: "acme:azureResourceGroup:rg-keyvaultlog", type: "memberOf" },
      { from: kv, to: "acme:azureResourceType:microsoft.keyvault/vaults", type: "memberOf" },
    ]));
    // The input reads the hub it is matched to; the hub no input reads is read by none.
    expect(edges.filter((x) => x.type === "reads")).toEqual([{ from: eh.id, to: "acme:azureEventHub:acme-eh/aad-signins", type: "reads", origin: "inferred" }]);
    const shared = entities.filter((e) => ["azureEventHub", "azureResourceGroup", "azureResourceType"].includes(e.type));
    expect(shared.map((e) => [e.type, e.displayName, (e.properties as { azureStatus?: string }).azureStatus ?? ""])).toEqual(expect.arrayContaining([
      ["azureEventHub", "acme-eh/aad-signins", "Read by Splunk"],
      ["azureEventHub", "acme-eh/keyvault-logs", "No input reads it"],
      ["azureResourceGroup", "rg-keyvaultlog (resource group)", ""],
      ["azureResourceType", "Key Vault (Microsoft.KeyVault/vaults)", ""],
      ["azureResourceType", "Entra ID (tenant) (microsoft.aadiam)", ""],
    ]));
    expect(shared).toHaveLength(5);
    expect(shared.find((e) => e.type === "azureResourceGroup")!.properties).toEqual({ resourceGroup: "rg-keyvaultlog", resources: ["kvmgt"], diagnosticSettings: ["keyvaultlogs"] });
    // Each category switched on feeds its setting: category -> setting -> input.
    expect(edges.filter((x) => x.to === entra || x.to === kv)).toEqual(expect.arrayContaining([
      { from: `${entra}/log:SignInLogs`, to: entra, type: "feeds" },
      { from: `${kv}/log:AuditEvent`, to: kv, type: "feeds" },
      { from: `${kv}/log:AzurePolicyEvaluationDetails`, to: kv, type: "feeds" },
      { from: `${kv}/metric:AllMetrics`, to: kv, type: "feeds" },
    ]));
    expect(edges.filter((x) => x.to === entra || x.to === kv)).toHaveLength(4);
    // The categories switched on: each feeds the input that reads its hub, if any.
    const cats = entities.filter((e) => e.type === "azureDiagnosticCategory");
    expect(cats.map((e) => [e.name, (e.properties as { azureStatus: string }).azureStatus]).sort()).toEqual([
      ["AllMetrics", "No input reads it"], ["AuditEvent", "No input reads it"], ["AzurePolicyEvaluationDetails", "No input reads it"], ["SignInLogs", "Read by Splunk"],
    ]);
    expect(edges.filter((x) => (x.from.includes("/log:") || x.from.includes("/metric:")) && x.to === eh.id)).toEqual([]);
    expect(JSON.stringify(entities)).not.toMatch(/1111-2222|subscriptions|azdiag-/);
    const health = Object.fromEntries(entities.map((e) => [e.name, e.health?.checks.map((c) => [c.check, c.status])]));
    expect(health).toEqual({ keyvaultlogs: [["azureEventHub", "critical"]], "to-splunk": [["azureEventHub", "ok"]] });
    expect(findings(entities).map((f) => [f.entity.name, f.message.split(".")[0]])).toEqual([["keyvaultlogs", "No input reads it: acme-eh/keyvault-logs"]]);
  });

  it("joins the catalog: relationships, lineage to the index, search by hub name and facets", () => {
    const b = withAzureSettings(bundle(), settings);
    expect(contentKey(b)).toMatch(/^g1:abc:az[0-9a-f]+$/);
    const c = new Catalog(b);
    const entra = "acme:azureDiagnosticSetting:Entra ID (tenant)/to-splunk";
    expect(c.edgesFrom(entra).filter((x) => x.type === "feeds").map((x) => x.to).sort()).toEqual([eh.id, "acme:azureEventHub:acme-eh/aad-signins"].sort());
    expect(c.edgesFrom(entra).filter((x) => x.type === "memberOf").map((x) => x.to)).toEqual(["acme:azureResourceType:microsoft.aadiam"]);
    expect(c.edgesTo("acme:azureEventHub:acme-eh/aad-signins").map((x) => x.from).sort()).toEqual([eh.id, entra].sort());
    expect(c.edgesTo(eh.id).map((x) => x.from)).toEqual([entra]);
    expect(c.edgesTo(entra).map((x) => x.from)).toEqual([`${entra}/log:SignInLogs`]);
    const s = new EntitySearch(b.entities, { type: FACETS.type, azureStatus: FACETS.azureStatus, azureResource: FACETS.azureResource });
    // The hub, the setting, and its categories that go to that hub.
    expect(s.query("keyvault-logs").results.map((e) => e.name).sort()).toEqual(["AllMetrics", "AuditEvent", "AzurePolicyEvaluationDetails", "acme-eh/keyvault-logs", "keyvaultlogs"]);
    expect(s.query("", { type: ["azureEventHub"], azureStatus: ["No input reads it"] }).results.map((e) => e.name)).toEqual(["acme-eh/keyvault-logs"]);
    expect(s.query("rg-keyvaultlog", { type: ["azureResourceGroup"] }).results.map((e) => e.name)).toEqual(["rg-keyvaultlog"]);
    expect(s.query("", { type: ["azureResourceType"], azureResource: ["Key Vault"] }).results.map((e) => e.name)).toEqual(["Microsoft.KeyVault/vaults"]);
    expect(s.query("", { type: ["azureDiagnosticSetting"], azureStatus: ["No input reads it"] }).results.map((e) => e.name)).toEqual(["keyvaultlogs"]);
    expect(s.query("", { type: ["azureDiagnosticSetting"], azureResource: ["Key Vault"] }).results.map((e) => e.name)).toEqual(["keyvaultlogs"]);
    expect(s.query("", { type: ["azureDiagnosticCategory"], azureStatus: ["Read by Splunk"] }).results.map((e) => e.name)).toEqual(["SignInLogs"]);
  });

  it("links a setting to the Azure tenant of the inputs that read it, found by the tenant's name", () => {
    const tid = "0f1e2d3c-aaaa-bbbb-cccc-111122223333";
    const tenant = { id: `azureTenant:${tid}`, type: "azureTenant", name: tid, displayName: `Azure tenant ${tid}`, instance: "acme", product: "splunk", properties: { tenantId: tid } } as Entity;
    const b0 = bundle() as CatalogBundle;
    const withTenant = { ...b0, entities: [...b0.entities, tenant], edges: [...b0.edges, { from: eh.id, to: tenant.id, type: "uses" as const }] };
    const b = withAzureSettings(withTenant, settings);
    const entra = "acme:azureDiagnosticSetting:Entra ID (tenant)/to-splunk";
    const kv = "acme:azureDiagnosticSetting:rg-keyvaultlog/kvmgt/keyvaultlogs";
    expect(b.edges.filter((x) => x.to === tenant.id && x.from !== eh.id)).toEqual([{ from: entra, to: tenant.id, type: "uses", origin: "inferred" }]);
    expect(b.entities.find((e) => e.id === entra)!.properties).toMatchObject({ tenantIds: [tid] });
    expect(b.entities.find((e) => e.id === kv)!.properties).not.toHaveProperty("tenantIds");
    const named = withTenantNames(b, [{ _key: `aztenant-${tid}`, kind: "azureTenantName", tenantId: tid, name: "Contoso production", at: "2026-12-06T00:00:00Z" }]);
    expect(named.entities.find((e) => e.id === entra)!.properties).toMatchObject({ tenantNames: ["Contoso production"] });
    const c = new Catalog(named);
    expect(c.edgesTo(tenant.id).map((x) => x.from).sort()).toEqual([entra, eh.id].sort());
    const s = new EntitySearch(named.entities, { type: FACETS.type });
    expect(s.query("contoso production").results.map((e) => e.id)).toEqual(expect.arrayContaining([tenant.id, entra]));
    // Imported again: no link is left twice; names removed: the setting keeps no name.
    const again = withAzureSettings(named, settings);
    expect(again.edges.filter((x) => x.from === entra && x.to === tenant.id)).toHaveLength(1);
    expect(withTenantNames(named, []).entities.find((e) => e.id === entra)!.properties).not.toHaveProperty("tenantNames");
  });

  it("replaces the settings added before, and leaves a catalog with none as it was", () => {
    const once = withAzureSettings(bundle(), settings);
    const again = withAzureSettings(once, settings.slice(0, 1));
    expect(again.entities.filter((e) => e.type === "azureDiagnosticSetting")).toHaveLength(1);
    expect(again.edges.filter((x) => x.from.includes("azureDiagnosticSetting") && x.to === eh.id)).toEqual([]);
    expect(again.entities.filter((e) => e.type === "azureDiagnosticCategory")).toHaveLength(3);
    const none = withAzureSettings(again, []);
    expect(none.entities.some((e) => e.type === "azureDiagnosticSetting")).toBe(false);
    const plain = bundle();
    expect(withAzureSettings(plain, [])).toBe(plain);
  });
});
