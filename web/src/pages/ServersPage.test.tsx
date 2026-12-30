import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle, demoBundleWithEdge } from "../lib/demoCatalog.testutil";
import { ageText, byHealth, eventsSeen, hecTokens, serverInputs, isStale, licencePct, serverFacts, kbText, objectsByType, servers, versionMismatches, type ServerRow } from "../lib/servers";
import { ServersPage } from "./ServersPage";
import { findingText, SECTIONS, sectionParam, serverExport, serverGlance, serverGroups } from "./ServerPanel";

const demo = new Catalog(demoBundle());

function page(path: string): string {
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}><ServersPage /></MemoryRouter></CatalogCtx.Provider>);
}

/** Every section page of a server's panel, one after the other (those it has). */
function everyPage(key: string, extra = ""): string {
  return SECTIONS.map(([name]) => page(`/servers?sel=${encodeURIComponent(key)}${extra}&sec=${sectionParam(name)}`))
    .filter((html, i) => new RegExp(`aria-current="page"[^>]*>${SECTIONS[i][0]}`).test(html)).join("");
}

/** The group titles the panel shows, in order. */
const titlesOf = (html: string) => [...html.matchAll(/<h4 class="server-group-title"><button[^>]*>([^<]+)/g)].map((m) => m[1].replace("&amp;", "&"));

const row = (name: string, extra: Partial<ServerRow>): ServerRow => ({
  key: name, name, roles: [], otherVersions: [], built: [], stacks: ["s"], states: [], streams: [], indexes: [],
  serverClasses: [], apps: [], managedBy: [], checks: [], objects: [], ...extra,
});

describe("servers page helpers", () => {
  it("puts the worst health first", () => {
    const sorted = byHealth([row("b", { health: "ok" }), row("a", {}), row("c", { health: "critical" }), row("d", { health: "warning" })]);
    expect(sorted.map((r) => r.name)).toEqual(["c", "d", "b", "a"]);
  });

  it("says how long ago, and flags servers not seen in the day before the build", () => {
    const built = "2026-12-10T08:00:00Z";
    expect(ageText("2026-12-10T05:00:00Z", built)).toBe("3 hours ago");
    expect(ageText("2026-11-06T07:34:00Z", built)).toBe("34 days ago");
    expect(isStale(row("x", { lastSeen: "2026-12-09T07:00:00Z" }), built)).toBe(true);
    expect(isStale(row("x", { lastSeen: "2026-12-09T09:00:00Z" }), built)).toBe(false);
    expect(isStale(row("x", {}), built)).toBe(false);
  });

  it("shows sizes in the unit that reads best", () => {
    expect([kbText(820), kbText(1448), kbText(3 * 1024 * 1024)]).toEqual(["820 KB", "1.4 MB", "3.0 GB"]);
    expect(kbText(undefined)).toBe("");
  });

  it("finds forwarders newer than their indexers and mixed major versions, leaving Splunk Cloud, SOAR and UBA out", () => {
    const m = versionMismatches([
      row("idx", { roles: ["Indexer"], version: "9.2.1" }),
      row("uf", { roles: ["Universal forwarder"], version: "9.4.0" }),
      row("old", { roles: ["Universal forwarder"], version: "8.2.12" }),
      row("cloud", { roles: ["Splunk Cloud"], version: "10.6.2" }),
      row("soar", { roles: ["SOAR"], version: "6.4.0" }),
    ]);
    // Splunk Cloud is the newest receiver, so no forwarder is ahead; it is not counted in the majors.
    expect(m.map((x) => x.message)).toEqual(["2 major versions in use (8.x, 9.x)"]);
    expect(m[0].servers).toEqual(["idx", "uf", "old"]);
    const ahead = versionMismatches([row("idx", { roles: ["Indexer"], version: "9.2.1" }), row("uf", { roles: ["Universal forwarder"], version: "9.4.0" })]);
    expect(ahead).toEqual([{ stack: "s", servers: ["uf"], message: "forwarders newer than the indexers (9.2.1)" }]);
  });

  it("groups a server's catalog objects by type", () => {
    const e = (id: string, type: string, instance: string) => ({ id, type, name: "h", instance }) as unknown as Entity;
    expect(objectsByType([e("1", "host", "a"), e("2", "host", "b"), e("3", "forwarder", "a")]).map((g) => [g.type, g.instances])).toEqual([["host", ["a", "b"]], ["forwarder", ["a"]]]);
  });
});

describe("more of what a server's objects say", () => {
  const all = servers(new Catalog(demoBundleWithEdge()));
  const by = (n: string) => all.find((r) => r.name === n)!;
  const facts = (n: string, group: string) => Object.fromEntries(serverFacts(by(n))[group]);

  it("a forwarder: type, deployment client, events and blocked queues", () => {
    expect(facts("uf-linux-01", "Identity")).toMatchObject({ "Forwarder type": "Universal forwarder", Architecture: "x86_64", Package: "universal forwarder" });
    expect(facts("uf-linux-01", "Deployment")["App states"]).toBe("acme_all_outputs: Ok, acme_linux_inputs: Ok, acme_linux_scripts: Ok");
    expect(facts("uf-linux-01", "Deployment")["Last phoned home"]).toBe("2026-11-06 07:34 (every 30 s)");
    expect(facts("uf-linux-01", "Data")).toMatchObject({ "Events seen (24 hours)": "5,278", "Queues blocked (24 hours)": "parsingqueue 83% → tcpout_primary_indexers 21%" });
    expect(eventsSeen(by("uf-linux-01"))).toBe(5278);
  });

  it("a server a stack was built on: licence, KV store, splunkd features", () => {
    expect(facts("9306d2af8296", "License")["License used today"]).toBe("4.7 GB of 5.0 GB (94%)");
    expect(facts("9306d2af8296", "Resources")["KV store"]).toBe("ready, wiredTiger");
    expect(facts("9306d2af8296", "Resources")["splunkd features not green"]).toContain("Ingestion Latency (yellow)");
    expect(licencePct(by("9306d2af8296"))).toBe(94);
    // Two stacks are built on this machine: each fact once.
    const identity = serverFacts(by("9306d2af8296")).Identity.map(([k]) => k);
    expect(identity.filter((k) => k === "Server name")).toHaveLength(1);
    expect(facts("9306d2af8296", "Identity").Product).toBe("Splunk Enterprise");
  });

  it("Splunk Cloud, Edge Processor and Stream details", () => {
    expect(facts("acme.api.scs.splunk.com", "Service")).toMatchObject({ Region: "region-syd10", Stack: "acme" });
    expect(facts("edge-processor-prod", "Service")).toMatchObject({ HEC: "on", "Forwarder traffic (S2S)": "not encrypted" });
    expect(facts("streamfwd-dmz-01", "Data")["Stream sourcetypes"]).toBe("stream:dns, stream:http, stream:http_slow");
  });
});

describe("servers page", () => {
  it("shows tiles, puts health next to the name and leaves IP off until chosen", () => {
    const html = page("/servers");
    expect(html).toContain("with findings");
    expect(html).toContain("not seen in 24 h");
    // Demo servers include critical ones: the tile is red, not amber.
    expect(html).toMatch(/tile-critical[^"]*"[^>]*>(?:(?!<\/button>).)*with findings/s);
    const heads = [...html.matchAll(/<th[^>]*>.*?<button[^>]*>([^<]+)</g)].map((m) => m[1]);
    expect(heads.slice(0, 3)).toEqual(["Server", "Health", "Roles"]);
    expect(heads).toContain("CPU cores");
    expect(heads).not.toContain("IP"); // off until chosen
    expect(html).toContain("Columns (");
    expect(html).not.toContain("server-panel");
  });

  it("opens the chosen server in a panel, findings first", () => {
    const key = servers(demo).find((r) => r.name === "uf-linux-01")!.key;
    const html = page(`/servers?sel=${encodeURIComponent(key)}`);
    expect(html).toContain('aria-labelledby="server-panel-title"');
    expect(html).toContain('class="row-selected"');
    expect(html.indexOf('id="server-group-findings"')).toBeLessThan(html.indexOf('class="server-group-title"'));
    expect(titlesOf(html)[0]).toBe("Identity");
    expect(html).toContain("Open lineage");
    expect(html).toContain('aria-pressed="false"');
    expect(html).not.toContain("server-panel server-panel-max");
  });

  it("lists the servers without findings under Health: OK", () => {
    const all = servers(demo);
    const ok = all.filter((r) => !r.health || r.health === "ok").length;
    expect(ok).toBeGreaterThan(0);
    expect(page("/servers?health=ok")).toContain(`${ok} of ${all.length} servers shown`);
  });

  it("links to a lineage view and to findings the search finds", () => {
    const rows = servers(demo);
    const idx = rows.find((r) => r.name === "acme-idx02.acme.example")!;
    const html = page(`/servers?sel=${encodeURIComponent(idx.key)}`);
    // The findings are on the object named by the short host name, not the full domain name.
    expect(html).toContain(`href="/findings?q=${encodeURIComponent(idx.checks[0].on.name)}"`);
    expect(html).not.toContain("q=acme-idx02.acme.example");
    // A finding on the stack's own object does not make the link search for the stack's name
    // (which every finding in the stack matches): the server's own objects come first.
    const shRow = rows.find((r) => r.name === "9306d2af8296")!;
    expect(shRow.checks[0].on.type).toBe("instance");
    expect(page(`/servers?sel=${encodeURIComponent(shRow.key)}`)).toContain(`href="/findings?q=9306d2af8296"`);
    // Only stack findings: the short host name, which those findings' messages name.
    const idx1 = rows.find((r) => r.name === "acme-idx01.acme.example")!;
    // (Its own findings are the support lifecycle's, on its splunkServer object, only.)
    expect(idx1.checks.every((c) => c.on.type === "instance" || c.check === "versionEndOfSupport")).toBe(true);
    expect(page(`/servers?sel=${encodeURIComponent(idx1.key)}`)).toContain(`href="/findings?q=acme-idx01"`);
    // The search head's host object has a Lineage tab; its splunkServer object has none.
    const sh = rows.find((r) => r.name === "9306d2af8296")!;
    const host = sh.objects.find((e) => e.type === "host")!;
    expect(page(`/servers?sel=${encodeURIComponent(sh.key)}`)).toMatch(new RegExp(`href="/entity/${encodeURIComponent(host.id)}\\?tab=lineage"[^>]*>Open lineage<`));
    // A server with neither a host nor a deployment client object: its page, not a missing tab.
    const cloud = rows.find((r) => r.objects.length > 0 && r.objects.every((e) => e.type !== "host" && e.type !== "deploymentClient" && !e.lineage))!;
    const html2 = page(`/servers?sel=${encodeURIComponent(cloud.key)}`);
    expect(html2).toContain("Open its page");
    expect(html2).not.toContain("Open lineage");
  });

  it("maximises the panel over the page, with the facts in columns", () => {
    const key = servers(demo).find((r) => r.name === "uf-linux-01")!.key;
    const html = page(`/servers?sel=${encodeURIComponent(key)}&panel=max`);
    expect(html).toContain("server-panel server-panel-max");
    expect(html).toContain("Restore");
    expect(html).toContain("server-panel-groups");
  });

  it("shows HTTP Event Collector on the server a stack was built on, with each token", () => {
    const row = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const tokens = hecTokens(demo, row);
    expect(tokens.map((t) => t.name.replace("http://", ""))).toEqual(["k8s_cluster_logs", "aws_firehose", "acme_storefront", "payments_api", "mobile_app", "legacy_iot"]);
    const html = everyPage(row.key);
    expect(titlesOf(html)).toContain("HEC");
    expect(titlesOf(html).indexOf("Data")).toBeLessThan(titlesOf(html).indexOf("HEC"));
    expect(html).toContain("on, port 8088");
    expect(html).toContain("Tokens (6)");
    expect(html).toContain("32,133,600");
    expect(html).toContain("1 disabled, 1 with no events");
    // A forwarder has no stack built on it: no HEC group.
    const uf = servers(demo).find((r) => r.name === "uf-linux-01")!;
    expect(hecTokens(demo, uf)).toEqual([]);
    expect(titlesOf(everyPage(uf.key))).not.toContain("HEC");
  });

  it("lists a server's inputs by kind: its stacks' own, and those a deployment server sends it", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const kinds = serverInputs(demo, sh);
    expect(kinds.some(([k]) => k === "http")).toBe(false); // HEC tokens have their own group
    expect(kinds[0][0]).toBe("monitor");
    expect(kinds.flatMap(([, xs]) => xs).every((x) => x.input.instance === "acme" && !x.deploymentApp)).toBe(true);
    const html = everyPage(sh.key);
    expect(titlesOf(html).indexOf("Inputs")).toBeLessThan(titlesOf(html).indexOf("HEC"));
    expect(html).toContain("File monitor (3)");
    expect(html).toContain("Windows event log (1)");
    expect(html).toContain("26 (22 kinds), 5 disabled");
    expect(html.indexOf("Modular inputs (")).toBeGreaterThan(html.indexOf("Windows event log (1)")); // add-ons last
    const uf = servers(demo).find((r) => r.name === "uf-linux-01")!;
    const sent = serverInputs(demo, uf).flatMap(([, xs]) => xs);
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.every((x) => x.deploymentApp && uf.apps.includes(x.deploymentApp))).toBe(true);
    expect(everyPage(uf.key)).toContain("from acme_linux_inputs");
  });

  it("shows every group in order, a page per section, with a menu and folding", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const html = everyPage(sh.key, "&panel=max");
    const titles = titlesOf(html);
    // State first on the overview; identity last. Maximised, groups with a table (Indexes, HEC)
    // come after the rest of their page so they do not split its columns.
    expect(titles).toEqual(["Resources", "License", "Identity", "Data", "Data flow", "Inputs", "Indexes", "HEC", "Searches", "Apps",
      "Data models and summaries", "Workload management", "Access", "Exposure", "Deployment server", "Changes since the last build", "Seen by"]);
    expect(html).toContain('aria-label="Server sections"');
    expect(html).toContain("Fold all");
    expect(html).toContain("Used a day, all license peers (30 days before today)");
    expect(html).toContain("27 (18.8 GB");
    expect(html).toContain("Receives from (7)");
    expect(html).toContain("Download JSON");
  });

  it("sets two servers side by side, marking the facts that differ", () => {
    const all = servers(demo);
    const sh = all.find((r) => r.name === "9306d2af8296")!, uf = all.find((r) => r.name === "uf-linux-01")!;
    const html = page(`/servers?sel=${encodeURIComponent(sh.key)}&cmp=${encodeURIComponent(uf.key)}`);
    expect(html).toContain("server-compare-table");
    expect(html).toContain('class="server-panel server-panel-max"'); // over the whole page
    expect(html).toContain("server-compare-differs");
    // Counted labels line up: one File monitor row for both.
    expect(html.match(/<th scope="row">(?:<span[^>]*>Differs: <\/span>)?File monitor<\/th>/g)).toHaveLength(1);
  });

  it("downloads a server as JSON and CSV from the facts it shows", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const stackName = (id: string) => demo.bundle.instances.find((i) => i.id === id)?.name ?? id;
    const groups = serverGroups(sh, { catalog: demo, stackName, builtAt: demo.bundle.generatedAt });
    const x = serverExport(sh, groups);
    const j = JSON.parse(x.json);
    expect(j.name).toBe("9306d2af8296");
    expect(j.groups.HEC.Status).toBe("on, port 8088");
    expect(j.groups.Apps.Apps).toBe("48, 4 disabled");
    expect(x.csv.split("\n")[0]).toBe('"Group","Fact","Value"');
    expect(x.csv).toContain('"License","License used today","4.7 GB of 5.0 GB (94%)"');
  });

  it("adds the Receives HEC role and the inputs and HEC token columns", () => {
    const all = servers(demo);
    expect(all.find((r) => r.name === "9306d2af8296")!.roles).toContain("Receives HEC");
    expect(all.find((r) => r.name === "uf-linux-01")!.roles).not.toContain("Receives HEC");
    expect(all.find((r) => r.name === "uf-linux-01")!.inputCount).toBe(5);
    const html = page("/servers");
    const heads = [...html.matchAll(/<th[^>]*>.*?<button[^>]*>([^<]+)</g)].map((m) => m[1]);
    expect(heads).toEqual(expect.arrayContaining(["Inputs", "HEC tokens"]));
  });
  it("adds the Syslog server role to the server whose build read an rsyslog configuration", () => {
    const all = servers(demo);
    const syslog = all.filter((r) => r.roles.includes("Syslog server")).map((r) => r.name);
    expect(syslog).toEqual(["hf-acme-01"]);
    expect(all.find((r) => r.name === "hf-acme-01")!.roles).toEqual(expect.arrayContaining(["Heavy forwarder", "Syslog server"]));
  });
  it("shows a section a page at a time, chosen from a menu, and names what is missing", () => {
    const uf = servers(demo).find((r) => r.name === "uf-linux-01")!;
    const at = (extra = "") => page(`/servers?sel=${encodeURIComponent(uf.key)}${extra}`);
    const menu = (html: string) => [...html.matchAll(/<a class="tab[^"]*"[^>]*>([^<]+)/g)].map((m) => m[1]);
    const current = (html: string) => html.match(/aria-current="page"[^>]*>([^<]+)/)?.[1];
    expect(SECTIONS.map(([s]) => s)).toEqual(["Overview", "Data", "Workload", "Security", "Management"]);
    // Only sections with something in them; the overview names the rest.
    const html = at();
    expect(menu(html)).toEqual(["Overview", "Data", "Management"]);
    expect(current(html)).toBe("Overview");
    expect(html).toContain("Findings");
    expect(html).toContain("Not known for this server: Workload, Security.");
    expect(html).toMatch(/aria-expanded="true" aria-controls="server-group-identity-facts">Identity</);
    expect(titlesOf(html)).not.toContain("Inputs");
    expect(html).toContain("In the catalog");
    // Each section's page has its groups open, and links to the pages either side.
    const data = at("&sec=data");
    expect(current(data)).toBe("Data");
    expect(titlesOf(data)).toEqual(["Data", "Data flow", "Inputs"]);
    expect(data).not.toMatch(/aria-expanded="false" aria-controls="server-group-/);
    expect(data).not.toContain("In the catalog");
    expect(data).toContain("Forwards into indexes");
    expect(data).toMatch(/Nothing in this catalog for Indexes, HEC/);
    expect(data).toMatch(/aria-label="Previous and next section".*Overview.*Management/);
    expect(data).toContain('href="/servers?sel=' + encodeURIComponent(uf.key) + '&amp;sec=management"');
    // A section it has nothing for, or one that does not exist, shows the overview.
    expect(current(at("&sec=workload"))).toBe("Overview");
    expect(current(at("&sec=nonsense"))).toBe("Overview");
  });

  it("opens the page and group the address names", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const html = page(`/servers?sel=${encodeURIComponent(sh.key)}&grp=HEC`);
    expect(html).toMatch(/aria-current="page"[^>]*>Data</);
    expect(html).toMatch(/aria-expanded="true" aria-controls="server-group-hec-facts">HEC</);
    // Each count at a glance leads to its group's page.
    const p2 = page(`/servers?sel=${encodeURIComponent(sh.key)}`);
    expect(p2).toMatch(/class="server-glance-item[^"]*"[^>]*href="[^"]*sec=data&amp;grp=HEC"/);
  });

  it("sums the server up at a glance, each count leading to its group", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const stackName = (id: string) => id;
    const g = serverGlance(sh, { catalog: demo, stackName, builtAt: demo.bundle.generatedAt });
    expect(g.map((x) => x.group)).toEqual(expect.arrayContaining(["Indexes", "Inputs", "HEC", "Apps"]));
    expect(g.find((x) => x.label === "HEC tokens")!.value).toBe(6);
    // Problems first, then signals, then plain counts.
    const rank = (x: (typeof g)[number]) => (x.tone === "critical" ? 0 : x.tone === "warning" ? 1 : x.count ? 3 : 2);
    expect(g.map(rank)).toEqual([...g.map(rank)].sort((a, b) => a - b));
    // Every reason HEC refused a request, summed over the 30 days: 549 parser errors, 17 auth,
    // 1,830 disabled token, 4 wrong URL, 9 oversized.
    expect(g.find((x) => x.label.startsWith("HEC errors"))).toMatchObject({ value: 2409, tone: "warning" });
    // Blocked 2 of 1,440 samples (under 1%, below the Blocked queues finding's 1%), but it
    // peaked at 92% full: the one HEC queue pill says so, in the tone Data → HEC → Queue uses.
    expect(g.find((x) => x.label.startsWith("HEC queue"))).toMatchObject({ label: "HEC queue peak", value: "92%", tone: "warning" });
    expect(g.find((x) => x.label.startsWith("HEC errors"))!.label).toMatch(/^HEC errors( in [^(]+)? \(1,830 to a disabled token\)$/);
    // Few runs: a count, not coloured.
    expect(g.find((x) => x.group === "Searches" && !x.count)).toMatchObject({ value: 2, label: "of 14 scheduled runs skipped", tone: undefined });
    expect(g.some((x) => x.label === "auth tokens expired")).toBe(true);
    expect(g.find((x) => x.group === "License")).toMatchObject({ value: "94%", tone: "warning" });
    expect(g.every((x) => typeof x.value === "string" || x.value > 0)).toBe(true);
    expect(page(`/servers?sel=${encodeURIComponent(sh.key)}`)).toContain('aria-label="At a glance"');
  });

  it("says which build a downloaded server comes from", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const stackName = (id: string) => demo.bundle.instances.find((i) => i.id === id)?.name ?? id;
    const ctx = { catalog: demo, stackName, builtAt: demo.bundle.generatedAt };
    const j = JSON.parse(serverExport(sh, serverGroups(sh, ctx), ctx).json);
    expect(j.schema).toBe("delvecat-server/1");
    expect(j.builtAt).toBe(demo.bundle.generatedAt);
    expect(j.stacks.length).toBe(sh.stacks.length);
  });

  it("offers servers sharing a role first when comparing", () => {
    const sh = servers(demo).find((r) => r.name === "9306d2af8296")!;
    const html = page(`/servers?sel=${encodeURIComponent(sh.key)}`);
    expect(html.indexOf('optgroup label="Sharing a role"')).toBeLessThan(html.indexOf('optgroup label="Other servers"'));
  });
});

describe("what a Splunk admin looks for on a server", () => {
  const all = servers(demo);
  const byName = (n: string) => all.find((r) => r.name === n || r.name.startsWith(`${n}.`))!;
  const stg = (n: string) => all.find((r) => (r.name === n || r.name.startsWith(`${n}.`)) && r.stacks.includes("acme-stg"))!;
  /** The panel's text, maximised so every group is open. */
  const text = (r: ServerRow) => everyPage(r.key, "&panel=max").replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ");
  const glance = (r: ServerRow) => serverGlance(r, { catalog: demo, stackName: (id) => id, builtAt: demo.bundle.generatedAt, all });

  it("shows the indexer cluster from a peer and from the manager", () => {
    const idx02 = byName("acme-idx02");
    expect(idx02.roles).toContain("Cluster peer");
    const t = text(idx02);
    expect(t).toContain("Peer status ✕ Down");
    expect(t).toContain("Other members (2)");
    expect(t).toContain("f20554d281a6 · Cluster manager");
    expect(t).toContain("acme-idx01.acme.example · Cluster peer · 9.4.17 · Up");
    expect(t).toContain("older than its cluster");
    expect(glance(idx02).map((g) => String(g.value))).toEqual(expect.arrayContaining(["Down", "9.3.2"]));
    const mgr = stg("f20554d281a6");
    const m = text(mgr);
    expect(m).toMatch(/Replication factor .*not met/i);
    expect(m).toContain("Peers (2)");
    expect(glance(mgr).some((g) => g.value === "replication factor" && g.label === "not met")).toBe(true);
    // A down peer: its cluster's copies, as the manager read them.
    expect(t).toMatch(/As read by f20554d281a6 ?, the manager, ! \d+ days ago/);
    expect(t).toMatch(/Replication factor 2 ✕ not met/);
    expect(glance(idx02).some((g) => g.value === "replication factor")).toBe(true);
  });

  it("follows a forwarder's data to its receivers and names the likely cause of its blocked queues", () => {
    const t = text(byName("uf-linux-01"));
    expect(t).toMatch(/Sends to \(2\)/);
    expect(t).toContain("May contribute");
    expect(t).toContain("indexqueue 10% blocked");
    expect(t).toContain("tcpout:primary_indexers");
    expect(t).toContain("Sent (24 h)");
    expect(t).toContain("os + 2 internal");
  });

  it("marks search heads, default certificates and Windows inputs on Linux", () => {
    expect(byName("9306d2af8296").roles).toContain("Search head");
    // On the Security page, for this server only.
    expect(text(byName("acme-idx01"))).toMatch(/Exposure Default certificate ! in use/);
    expect(text(byName("9306d2af8296"))).not.toContain("Default certificate seen on");
    // The finding is on the servers that use the certificate, not on the one whose stack saw them.
    // acme-sh01 matches no server row: it stays on the stack that saw it, named alone.
    expect(byName("9306d2af8296").checks.find((c) => c.check === "defaultCertificate")?.message).toMatch(/^A Splunk instance this stack saw, not matched to a server here \(acme-sh01\), uses/);
    expect(byName("acme-idx01").checks.find((c) => c.check === "defaultCertificate")?.message).toMatch(/^This server uses a certificate/);
  });

  it("shows search limits, the license quota, expired tokens and summaries left behind", () => {
    const sh = byName("9306d2af8296");
    const t = text(sh);
    expect(t).toContain("Searches at once");
    expect(t).toMatch(/Expired \(\d+\)/);
    expect(t).toContain("acceleration off: summary left on disk");
    expect(t).toContain("Used a day, all license peers");
  });

  it("keeps the staging machine smaller than production", () => {
    const g = glance(stg("f20554d281a6"));
    const v = (group: string) => g.find((x) => x.group === group && x.count)?.value;
    expect(v("Indexes")).toBe(20);
    expect(v("Apps")).toBe(35);
    expect(v("HEC")).toBe(3);
  });
});

describe("what a reader sees first", () => {
  const all = servers(demo);
  const sh = all.find((r) => r.name === "9306d2af8296")!;
  const html = page(`/servers?sel=${encodeURIComponent(sh.key)}`);

  it("lists critical findings first, without repeating the title", () => {
    const statuses = [...html.matchAll(/class="server-finding"><span class="status-label status-(\w+)"/g)].map((m) => m[1]);
    expect(statuses[0]).toBe("critical");
    expect(statuses.lastIndexOf("critical")).toBeLessThan(statuses.indexOf("warning"));
    expect(findingText("splunkd health report", "splunkd's health report: yellow: Disk")).toBe("yellow: Disk");
    expect(findingText("Blocked queues", "Queues blocked part of the time")).toBe("Queues blocked part of the time");
  });

  it("marks the pages that have problems in the menu, and says so to screen readers", () => {
    expect(html).toMatch(/>Data<span class="server-page-flag server-page-flag-(warning|critical)"/);
    expect(html).toMatch(/>Security<span class="server-page-flag server-page-flag-warning"[^>]*><\/span><span class="visually-hidden"> \(has warnings\)/);
    expect(html).toMatch(/>Overview<span class="server-page-count"> \d+<span class="visually-hidden"> findings<\/span><\/span><span class="server-page-flag server-page-flag-critical"/);
  });

  it("shows states in colour, blocked queues as a table and license use as a bar", () => {
    const data = page(`/servers?sel=${encodeURIComponent(sh.key)}&sec=data`);
    expect(data).toContain("server-queue-table");
    // The worst feature is the server's colour, as in the Monitoring Console.
    expect(html).toMatch(/splunkd health<\/dt><dd><span class="status-label status-warning">! yellow<\/span><span class="muted"> \(splunkd reports green overall\)/);
    expect(html).toMatch(/License used today.*class="server-meter"/s);
  });

  it("marks facts known on one server only apart from real differences when comparing", () => {
    const uf = all.find((r) => r.name === "uf-linux-01")!;
    const cmp = page(`/servers?sel=${encodeURIComponent(sh.key)}&cmp=${encodeURIComponent(uf.key)}`);
    expect(cmp).toContain("server-compare-missing");
    expect(cmp).toMatch(/known on one server only/);
  });
});
