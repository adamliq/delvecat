import { describe, expect, it } from "vitest";
import type { Entity, EntityType } from "../generated/catalog";
import { byName, EntitySearch, FACETS, isBuiltinSetting, propertyValues, searchableProperties, TEXT_FILTERS } from "./search";
import { demoBundle } from "./demoCatalog.testutil";

const ent = (type: EntityType, name: string, properties: Record<string, unknown> = {}): Entity =>
  ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", properties });

describe("search by values", () => {
  const acct = ent("addOnAccount", "prod_app", { tenantId: "0f1e2d3c-aaaa-bbbb-cccc-111122223333", cloudEnvironment: "Azure Public Cloud" });
  const out = ent("outputGroup", "tcpout:siem", { servers: ["siem1.acme.example:9997"] });
  const idx = ent("index", "web", { storage: { tiers: [{ tier: "warm", bucket: "acme-smartstore", provider: "Amazon S3" }] } });
  const search = new EntitySearch([acct, out, idx]);

  it("finds an object by a value it holds", () => {
    expect(search.search("0f1e2d3c-aaaa-bbbb-cccc-111122223333").map((e) => e.name)).toEqual(["prod_app"]);
    expect(search.search("siem1.acme.example").map((e) => e.name)).toEqual(["tcpout:siem"]);
    expect(search.search("acme-smartstore").map((e) => e.name)).toEqual(["web"]);
  });

  it("searches an rsyslog destination by what its rules compare with, not by its bulky settings", () => {
    const dest = ent("rsyslogDestination", "/data/syslog/a/%FROMHOST%/x.log", {
      globPath: "/data/syslog/a/*/x.log",
      rules: [{ order: 1, line: 9, ruleset: "remote", stop: true, filter: { kind: "property", property: "hostname", operator: "startswith", value: "core-sw" } }],
      pathParts: [{ text: "/data/syslog/a/" }, { property: "fromhost", host: true }],
      lint: [{ check: "rsyslogRegex", line: 9, message: "m", examples: ["corexsw"] }],
    });
    const p = searchableProperties(dest);
    expect(p.filterValues).toEqual(["core-sw"]);
    expect(p.rules).toBeUndefined();
    expect(p.lint).toBeUndefined();
    expect(new EntitySearch([dest]).search("core-sw").map((e) => e.type)).toEqual(["rsyslogDestination"]);
    // Other types keep a "rules" setting of their own.
    const stream = ent("streamDefinition", "dns", { rules: [{ value: "x" }] });
    expect(searchableProperties(stream).rules).toBeDefined();
  });

  it("collects short text values, not dates or long text", () => {
    const values = propertyValues({ a: "x1", b: "2026-11-19T20:50:17Z", c: "y".repeat(300), d: ["z1", { e: "w1" }], search: "index=web" });
    expect(values).toEqual(["x1", "z1", "w1"]);
  });

  it("ranks an exact value first, even one word search splits", () => {
    const macro = ent("macro", "rangemap", { definition: "rangemap field=x low=0-9 elevated=10-1" });
    const out2 = ent("outputGroup", "tcpout:siem2", { servers: ["10.9.0.1:9997"] });
    const s2 = new EntitySearch([macro, out2]);
    expect(s2.search("10.9.0.1")[0].name).toBe("tcpout:siem2");
    expect(s2.search("10.9.0.1:9997")[0].name).toBe("tcpout:siem2");
  });
});

describe("input type and Microsoft facets", () => {
  const inp = (name: string, kind: string, ms?: { addOn: string; service: string }) =>
    ({ id: `i:input:${name}`, type: "input", name, product: "splunk", instance: "i",
       properties: { kind, ...(ms ? { microsoft: ms } : {}) } }) as unknown as Entity;
  const ents = [
    inp("mscs_azure_event_hub://eh", "mscs_azure_event_hub", { addOn: "Splunk Add-on for Microsoft Cloud Services", service: "Event Hubs" }),
    inp("MS_AAD_signins://s", "MS_AAD_signins", { addOn: "Splunk Add-on for Microsoft Azure", service: "Entra ID sign-ins" }),
    inp("monitor:///var/log", "monitor"),
  ];
  const s = new EntitySearch(ents, { inputType: FACETS.inputType, microsoftService: FACETS.microsoftService, microsoftAddOn: FACETS.microsoftAddOn });
  it("filters by input type, Microsoft service and add-on", () => {
    expect(s.query("", { inputType: ["monitor"] }).results.map((e) => e.name)).toEqual(["monitor:///var/log"]);
    expect(s.query("", { microsoftService: ["Event Hubs"] }).results.map((e) => e.name)).toEqual(["mscs_azure_event_hub://eh"]);
    expect(s.query("", { microsoftAddOn: ["Splunk Add-on for Microsoft Azure"] }).results.map((e) => e.name)).toEqual(["MS_AAD_signins://s"]);
  });
});

describe("SOAR playbooks", () => {
  const pb = (name: string, properties: Record<string, unknown>) => ({ ...ent("soarPlaybook", name, properties), product: "soar" }) as Entity;
  const ents = [
    pb("phish_triage", { playbookType: "automation", trigger: "artifact_created", repository: "community", committedBy: "Jo Lee", lastEditedBy: "jlee",
      docstring: `Triage phishing emails: ${"look up the sender and every link it holds, ".repeat(6)}then quarantine with mailbox purge.` }),
    pb("block_sender", { playbookType: "input", repository: "local" }),
  ];
  const s = new EntitySearch(ents, { playbookType: FACETS.playbookType, playbookTrigger: FACETS.playbookTrigger, playbookRepository: FACETS.playbookRepository });
  it("filters by type, trigger and repository", () => {
    expect(s.query("", { playbookType: ["input"] }).results.map((e) => e.name)).toEqual(["block_sender"]);
    expect(s.query("", { playbookTrigger: ["artifact_created"] }).results.map((e) => e.name)).toEqual(["phish_triage"]);
    expect(s.query("", { playbookRepository: ["community"] }).results.map((e) => e.name)).toEqual(["phish_triage"]);
  });
  it("finds a playbook by its docstring, however long, and by who committed or edited it", () => {
    expect(s.search("purge").map((e) => e.name)).toEqual(["phish_triage"]);
    expect(s.search("jlee").map((e) => e.name)).toEqual(["phish_triage"]);
    expect(s.search("community").map((e) => e.name)).toEqual(["phish_triage"]);
  });
});

describe("word index built after the page appears", () => {
  const many = Array.from({ length: 7000 }, (_, i) => ent("savedSearch", `search_${i}`, { search: `index=web_${i % 7}` }));
  it("is not built up front; a text search completes it, so results are never partial", () => {
    const s = new EntitySearch(many);
    expect(s.ready).toBe(false);
    expect(s.query("").results.length).toBe(7000); // filters and Browse need no index
    expect(s.query("search_6999").results[0].name).toBe("search_6999");
    expect(s.ready).toBe(true);
  });
  it("builds in steps in the background", async () => {
    const s = new EntitySearch(many);
    const done = s.indexInBackground();
    expect(s.ready).toBe(false);
    await done;
    expect(s.ready).toBe(true);
    expect(s.query("search_3").results.some((e) => e.name === "search_3")).toBe(true);
  });
});

describe("searching while the word index is still being built", () => {
  it("answers at once from names and descriptions, marked partial, then fully", async () => {
    const many = Array.from({ length: 9000 }, (_, i) => ent("savedSearch", `search_${i}`, { search: `index=web_${i % 7}` }));
    const s = new EntitySearch(many);
    const done = s.indexInBackground();
    const quick = s.query("search_8999");
    expect(quick.partial).toBe(true);
    expect(quick.results.map((e) => e.name)).toContain("search_8999");
    expect(s.query("web_3").results.length).toBe(0); // SPL text needs the full index
    await done;
    const full = s.query("web_3");
    expect(full.partial).toBeUndefined();
    expect(full.results.length).toBeGreaterThan(0);
  });
  it("when the index is planned but not started, a text search answers at once and starts it", async () => {
    const many = Array.from({ length: 9000 }, (_, i) => ent("savedSearch", `search_${i}`, { search: `index=web_${i % 7}` }));
    const s = new EntitySearch(many);
    s.planIndex();
    const quick = s.query("search_8999");
    expect(quick.partial).toBe(true);
    expect(s.ready).toBe(false);
    await s.whenReady();
    expect(s.query("web_3").results.length).toBeGreaterThan(0);
  });
});

describe("facet counts", () => {
  it("match the straightforward definition for any combination of filters", () => {
    const types = ["savedSearch", "dashboard", "index", "macro"] as const;
    const apps = ["a", "b", "c"];
    let seed = 7;
    const rnd = (n: number) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    const ents = Array.from({ length: 400 }, (_, i) => ({
      ...ent(types[rnd(4)], `o${i}`, {}),
      app: apps[rnd(3)],
      disabled: rnd(5) === 0,
      annotations: rnd(3) ? { tags: [["x"], ["y"], ["x", "y"], []][rnd(4)] } : undefined,
    })) as Entity[];
    const s = new EntitySearch(ents);
    const reference = (filters: Record<string, string[]>) => {
      const active = s.facetNames.filter((f) => filters[f]?.length);
      const passes = (e: Entity, skip?: string) => active.every((f) => f === skip || s.facets[f](e).some((v) => filters[f]!.includes(v)));
      const out: Record<string, Record<string, number>> = {};
      for (const f of s.facetNames) {
        const c: Record<string, number> = {};
        for (const e of ents) if (passes(e, f)) for (const v of new Set(s.facets[f](e))) c[v] = (c[v] ?? 0) + 1;
        out[f] = c;
      }
      return { out, n: ents.filter((e) => passes(e)).length };
    };
    const combos: Record<string, string[]>[] = [
      {}, { type: ["savedSearch"] }, { type: ["savedSearch", "macro"], app: ["a"] },
      { app: ["b"], status: ["disabled"] }, { tag: ["x"], type: ["index"], app: ["c", "a"] }, { tag: ["nope"] },
    ];
    for (const f of combos) {
      const got = s.query("", f);
      const want = reference(f);
      expect(got.results.length).toBe(want.n);
      for (const facet of s.facetNames) expect(Object.fromEntries(got.facets[facet])).toEqual(want.out[facet]);
    }
  });
});

describe("byName", () => {
  const e = (id: string, name: string, displayName?: string) => ({ id, name, displayName, type: "index" }) as unknown as Entity;
  it("puts exact names first, then names that start with the query, keeping order within each", () => {
    const list = [e("a", "summary_main"), e("b", "main_backup"), e("c", "main"), e("d", "x", "Main")];
    expect(byName("main", list).map((x) => x.id)).toEqual(["c", "d", "b", "a"]);
  });
  it("leaves the list alone for an empty query", () => {
    const list = [e("a", "b"), e("c", "a")];
    expect(byName("  ", list)).toBe(list);
  });
});

describe("suggestions and one-pass queries (large catalogs)", () => {
  const entities = demoBundle().entities;
  const search = new EntitySearch(entities);

  it("suggests the first results of the query, in the same order", () => {
    for (const q of ["main", "web", "acme", "access", "x"]) {
      expect(search.suggest(q, 8).map((e) => e.id)).toEqual(search.query(q).results.slice(0, 8).map((e) => e.id));
    }
    expect(search.suggest("  ", 8)).toEqual([]);
  });

  it("counts what it hides in the same pass (as filtering the full results did)", () => {
    for (const q of ["", "time", "web"]) {
      for (const filters of [{}, { type: ["timeRange", "index"] }]) {
        const all = search.query(q, filters).results;
        const shown = search.query(q, filters, "relevance", isBuiltinSetting);
        expect(shown.hidden).toBe(all.filter(isBuiltinSetting).length);
        expect(shown.results.map((e) => e.id)).toEqual(all.filter((e) => !isBuiltinSetting(e)).map((e) => e.id));
      }
    }
  });

  it("reuses a match across filters, and matches again once the word index is complete", async () => {
    const s = new EntitySearch(entities);
    void s.indexInBackground(); // no step has run yet: names, apps and descriptions only
    expect(s.query("web").partial).toBe(true);
    expect(s.query("web", { type: ["index"] }).partial).toBe(true);
    await s.whenReady();
    const full = s.query("web");
    expect(full.partial).toBeUndefined();
    expect(full.results.map((e) => e.id)).toEqual(new EntitySearch(entities).query("web").results.map((e) => e.id));
  });
});

describe("one stack's search (R-37)", () => {
  const mk = (instance: string, name: string) => ({ id: `${instance}:index:${name}`, type: "index", name, instance, product: "splunk" }) as Entity;
  const all = [mk("a", "web"), mk("b", "web"), mk("a", "fw"), mk("b", "web_errors")];
  it("finds only its stack's objects, using the whole catalog's word index", () => {
    const full = new EntitySearch(all);
    const one = new EntitySearch(all.filter((e) => e.instance === "b"), {}, full);
    expect(one.query("web").results.map((e) => e.id).sort()).toEqual(["b:index:web", "b:index:web_errors"]);
    expect(one.query("").results).toHaveLength(2);
    expect(one.query("", { instance: ["a"] }).results).toHaveLength(0);
    expect(one.ready).toBe(full.ready);
    expect((one as unknown as { index?: unknown }).index).toBeUndefined();
  });
});

describe("browsing everything counted ahead of time (R-20)", () => {
  it("gives the same results and counts as counting on the spot", async () => {
    const bundle = demoBundle();
    const fresh = new EntitySearch(bundle.entities).query("", {}, "relevance", isBuiltinSetting);
    const ahead = new EntitySearch(bundle.entities);
    await ahead.browseInBackground(isBuiltinSetting);
    const got = ahead.query("", {}, "relevance", isBuiltinSetting);
    expect(got.results.map((e) => e.id)).toEqual(fresh.results.map((e) => e.id));
    expect(got.hidden).toBe(fresh.hidden);
    for (const f of Object.keys(fresh.facets)) expect([...got.facets[f]]).toEqual([...fresh.facets[f]]);
    // A filter or a text query is still worked out on the spot.
    expect(ahead.query("", { type: ["index"] }).results.every((e) => e.type === "index")).toBe(true);
  });
  it("puts awkward names in the same order in the background as on the spot", async () => {
    const names = ["b", "B", "a", "_internal", "/opt/x", "é", "e", "a", "10", "9", "Zeta", "zeta", "a-b", "a_b", "ab", "_audit", "é"];
    const ents = names.map((name, i) => ({ id: `x:index:${i}`, type: "index", name, instance: "x", product: "splunk", ...(i % 5 === 0 ? { displayName: name.toUpperCase() } : {}) }) as Entity);
    const want = new EntitySearch(ents).query("", {}, "relevance").results.map((e) => e.id);
    const s = new EntitySearch(ents);
    await s.browseInBackground();
    expect(s.query("", {}, "relevance").results.map((e) => e.id)).toEqual(want);
  });

  it("filters the counted list to the same results, counts and hidden number as starting over", async () => {
    const bundle = demoBundle();
    for (const hide of [isBuiltinSetting, undefined]) {
      const viaQuery = new EntitySearch(bundle.entities);
      viaQuery.query("", {}, "relevance", hide); // counted by a query
      const viaBackground = new EntitySearch(bundle.entities);
      await viaBackground.browseInBackground(hide);
      // Only types ticked: added up from the counts by type (when counted in the background).
      for (const filters of [{ type: ["savedSearch"] }, { type: ["index", "lookup"] }, { type: ["noSuchType"] }, { type: ["index", "lookup"], app: ["acme_web"] }, { product: ["splunk"] }]) {
        for (const sort of ["relevance", "name", "type", "used", "problems"] as const) {
          const want = new EntitySearch(bundle.entities).query("", filters, sort, hide);
          for (const s of [viaQuery, viaBackground]) {
            const got = s.query("", filters, sort, hide);
            expect(got.results.map((e) => e.id)).toEqual(want.results.map((e) => e.id));
            expect(got.hidden).toBe(want.hidden);
            for (const f of Object.keys(want.facets)) expect([...got.facets[f]]).toEqual([...want.facets[f]]);
          }
        }
      }
    }
  });
});

describe("browse sorts", () => {
  const a = { ...ent("index", "_internal"), health: { status: "ok" } } as Entity;
  const b = { ...ent("savedSearch", "beta"), health: { status: "warning" }, usage: { runs: 3, users: 1 } } as Entity;
  const c = { ...ent("savedSearch", "alpha"), health: { status: "critical" }, usage: { runs: 10 } } as Entity;
  const d = { ...ent("index", "main"), usage: { adhocSearches: 4 } } as Entity;
  const f = ent("source", "/opt/splunk/var/log/splunk/splunkd.log");
  const s = new EntitySearch([a, b, c, d, f]);
  const names = (sort: Parameters<EntitySearch["query"]>[2]) => s.query("", {}, sort).results.map((e) => e.name);
  it("lists Splunk's internal objects and file paths after the others by name", () => {
    expect(names("name")).toEqual(["alpha", "beta", "main", "_internal", "/opt/splunk/var/log/splunk/splunkd.log"]);
    expect(names("relevance")).toEqual(names("name"));
  });
  it("puts problems first: critical, then warnings", () => {
    // main (no health) and _internal (ok) after them, by name with the internal one last.
    expect(names("problems")).toEqual(["alpha", "beta", "main", "_internal", "/opt/splunk/var/log/splunk/splunkd.log"]);
  });
  it("puts the most used first: runs, then ad-hoc searches naming it", () => {
    expect(names("used")).toEqual(["alpha", "beta", "main", "_internal", "/opt/splunk/var/log/splunk/splunkd.log"]);
  });
});

describe("next steps and drilldown filters", () => {
  const brute = ent("correlationSearch", "Brute Force", {
    nextSteps: "Ping the HOST owner, then reset the account.",
    drilldowns: [{ name: " View failed logins " }, { name: "View failed logins" }, { name: "" }, { name: "Show host risk" }],
  });
  const plain = ent("correlationSearch", "Port Scan", { drilldowns: [{ name: "Show host risk" }] });
  const none = ent("savedSearch", "Daily report");
  const s = new EntitySearch([brute, plain, none]);

  it("lists each drilldown name once, trimmed", () => {
    expect(FACETS.drilldownName(brute)).toEqual(["View failed logins", "Show host risk"]);
    expect(FACETS.drilldownName(none)).toEqual([]);
  });

  it("keeps only objects whose next steps contain the text, in any case", () => {
    expect(TEXT_FILTERS.steps(none)).toBe("");
    expect(s.query("", {}, "relevance", undefined, { steps: "ping the host" }).results.map((e) => e.name)).toEqual(["Brute Force"]);
    expect(s.query("", {}, "relevance", undefined, { steps: "nothing like it" }).results).toEqual([]);
    expect(s.query("", {}, "relevance", undefined, { steps: "  " }).results).toHaveLength(3);
  });

  it("is not everything with a text filter", () => {
    expect(s.isEverything("", {}, "relevance")).toBe(true);
    expect(s.isEverything("", {}, "relevance", { steps: "ping" })).toBe(false);
  });

  it("filters by a drilldown name and finds objects by one", () => {
    expect(s.query("", { drilldownName: ["Show host risk"] }).results.map((e) => e.name).sort()).toEqual(["Brute Force", "Port Scan"]);
    expect(s.search("failed logins").map((e) => e.name)).toEqual(["Brute Force"]);
  });
});

describe("Azure subscriptions of Microsoft inputs", () => {
  const A = "7a6b5c4d-2222-3333-4444-555566667777";
  const B = "9a8b7c6d-1111-2222-3333-444455556666";
  const audit = ent("input", "mscs_azure_audit://prod", { microsoft: { subscriptionIds: [A] } });
  const rg = ent("input", "mscs_azure_resource://rg", { microsoft: { subscriptionIds: [A, B] } });
  const sub = ent("azureSubscription", B);
  const other = ent("input", "monitor://x");
  const s = new EntitySearch([audit, rg, sub, other], { azureSubscription: FACETS.azureSubscription });

  it("filters by subscription and finds inputs by its id", () => {
    expect(FACETS.azureSubscription(rg)).toEqual([A, B]);
    expect(FACETS.azureSubscription(other)).toEqual([]);
    expect(s.query("", { azureSubscription: [B] }).results.map((e) => e.name).sort()).toEqual([B, "mscs_azure_resource://rg"]);
    expect(s.search(A).map((e) => e.name).sort()).toEqual(["mscs_azure_audit://prod", "mscs_azure_resource://rg"]);
  });
});

describe("sortSteps", () => {
  it("sorts as a stable sort does, a slice at a time", async () => {
    const { sortSteps } = await import("./search");
    const list = Array.from({ length: 20000 }, (_, i) => ({ k: (i * 7919) % 1000, i }));
    const run = sortSteps(list, (a, b) => a.k - b.k);
    let pauses = 0;
    let r = run.next();
    while (!r.done) { pauses++; r = run.next(); }
    expect(pauses).toBeGreaterThan(5);
    expect(r.value.map((x) => x.i)).toEqual([...list].sort((a, b) => a.k - b.k).map((x) => x.i));
    expect(sortSteps([], (a: number, b: number) => a - b).next().value).toEqual([]);
  });
});

describe("data model datasets", () => {
  it("are objects of their own: found by name, by a field and with the type filter", () => {
    const failed = ent("dataModelDataset", "Authentication.Authentication.Failed_Authentication", {
      dataModel: "Authentication", datasetName: "Failed_Authentication", path: "Authentication.Failed_Authentication",
      fields: ["_time", "host", "action", "src_user"],
    });
    const s = new EntitySearch([failed, ent("dataModel", "Authentication")]);
    expect(s.search("Failed_Authentication").map((e) => e.type)).toEqual(["dataModelDataset"]);
    expect(s.search("src_user").map((e) => e.type)).toEqual(["dataModelDataset"]);
    expect(FACETS.type(failed)).toEqual(["dataModelDataset"]);
  });

  it("are in the demo catalog", () => {
    const names = demoBundle().entities.filter((e) => e.type === "dataModelDataset").map((e) => e.name);
    expect(names).toContain("Acme_Web.Requests");
  });
});

describe("Browse audit fixes (F2)", () => {
  it("sorts by type by the label shown, not the type id", () => {
    // Ids: adaptiveResponseAction < addOnAccount; labels: "Add-on Account" < "Alert Action".
    const s = new EntitySearch([ent("adaptiveResponseAction", "x"), ent("addOnAccount", "y")]);
    expect(s.query("", {}, "type").results.map((e) => e.type)).toEqual(["addOnAccount", "adaptiveResponseAction"]);
  });

  it("counts hidden built-in settings beside the type and origin values that show them", async () => {
    const builtin = ent("timeRange", "last_24h", { builtin: true });
    const custom = ent("timeRange", "my_range");
    const idx = ent("index", "main");
    const origin = (e: Entity) => [(e.properties as { builtin?: boolean }).builtin ? "built-in" : "custom"];
    for (const ahead of [false, true]) {
      const s = new EntitySearch([builtin, custom, idx], { origin });
      if (ahead) await s.browseInBackground(isBuiltinSetting);
      const r = s.query("", {}, "relevance", isBuiltinSetting);
      expect(r.results).toHaveLength(2);
      expect(r.hidden).toBe(1);
      // Ticking Time Ranges or built-in shows the built-in one: the counts say so.
      expect(r.facets.type.get("timeRange")).toBe(2);
      expect(r.facets.origin.get("built-in")).toBe(1);
      // Other filters still leave it out.
      expect(r.facets.instance.get("i")).toBe(2);
      // With a type ticked, the hidden one counts for the other types it could add.
      const t = s.query("", { type: ["index"] }, "relevance", isBuiltinSetting);
      expect(t.facets.type.get("timeRange")).toBe(2);
      expect(t.facets.origin.get("built-in")).toBeUndefined();
    }
  });

  it("leaves hosts and sources out of the description filter, as Home's share does", () => {
    expect(FACETS.documented(ent("host", "web01"))).toEqual([]);
    expect(FACETS.documented(ent("source", "/var/log/x"))).toEqual([]);
    expect(FACETS.documented(ent("index", "main"))).toEqual(["no"]);
  });
});
