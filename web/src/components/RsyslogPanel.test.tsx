import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { configOf, evaluate, type RsyslogConfig } from "../lib/rsyslog";
import { RsyslogConfigPanel, RsyslogDestinationPanel, rsyslogOwnKeys, TestResult } from "./RsyslogPanel";

const demo = new Catalog(demoBundle());
const REMOTE = "hf-acme-01:rsyslogConfig:/etc/rsyslog.d/remote.conf";
const dest = (name: string) => `hf-acme-01:rsyslogDestination:/etc/rsyslog.d/${name}`;

function render(id: string, Panel: typeof RsyslogConfigPanel, catalog: Catalog = demo) {
  const entity = catalog.byId.get(id);
  expect(entity, id).toBeDefined();
  const html = renderToStaticMarkup(<MemoryRouter><Panel catalog={catalog} entity={entity!} /></MemoryRouter>);
  return { html, text: html.replace(/<[^>]+>/g, "").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&") };
}

describe("RsyslogConfigPanel", () => {
  const { html, text } = render(REMOTE, RsyslogConfigPanel);
  it("lists the listeners and every rule in order, with links to the files they write", () => {
    expect(text).toContain("Listeners (2)");
    expect(text).toContain("50,000 messages per 5 seconds");
    expect(text).toContain("Rules, in the order rsyslog runs them (17)");
    // Rows in evaluation order: rule 2 (line 63) before rule 13 (line 110).
    expect(html.indexOf(">63<")).toBeLessThan(html.indexOf(">110<"));
    expect(html).toMatch(/<a [^>]*href="[^"]*rsyslogDestination[^"]*remote\.conf%23device44"[^>]*>device44<\/a>/);
    // A filter as written in the file.
    expect(text).toContain(':hostname, regex, "abc[1-2]-ns*"');
  });
  it("marks shadowed and commented-out rules, with why", () => {
    expect(text).toContain("Shadowed");
    expect(text).toContain("Commented out");
    expect(html).toMatch(/title="The rule on line 110 \(fromhost-ip\) never matches/);
  });
  it("shows the templates, the settings for the whole file, and the findings with the files they concern", () => {
    expect(text).toContain("Templates (8)");
    expect(text).toContain("FortigateDevname");
    expect(text).toContain("preserveCase");
    expect(text).toContain("rsyslog log files open to every local user");
    expect(text).toContain("rsyslog rule that never gets its messages");
    expect(text).toContain("Host names lower-cased");
    expect(text).toContain("For example: 10.1.1.11, 10.1.1.12, 10.1.1.13.");
  });
  it("offers the message tester (results appear once something is typed)", () => {
    expect(text).toContain("Try a message");
    expect(html).toContain('aria-live="polite"');
    expect(text).toContain("lower-cased because preserveCase is off");
    // rsyslog escapes control characters as it takes a message in (template2 keeps the default)
    expect(text).toContain("As rsyslog takes it in, a line break counts as #012 and a tab as #011; one at the end is dropped.");
  });
});

describe("RsyslogDestinationPanel", () => {
  it("marks the sender's folder and checks each input's host setting", () => {
    const { html, text } = render(dest("remote.conf#device78"), RsyslogDestinationPanel);
    expect(html).toMatch(/<mark title="Folder 5: the sender&#x27;s name">%HOSTNAME%<\/mark>/);
    expect(text).toContain("needs host_segment = 5");
    expect(text).toContain("Splunk inputs reading these files (1)");
    expect(text).toContain("host_segment = 4");
    expect(text).toContain("Wrong folder");
    expect(text).toContain("Commented out");
    expect(text).toContain("rsyslog regex that matches more than meant");
  });
  it("says a catch-all nobody reads is normal, and that other files are not indexed", () => {
    // The demo reads every file rsyslog writes: take those inputs away here.
    const b = demoBundle();
    const gone = new Set([dest("remote.conf#CatchAll"), dest("legacy.conf#Network2")]);
    const unread = new Catalog({ ...b, edges: b.edges.filter((e) => !(e.type === "feeds" && gone.has(e.from))) });
    expect(render(dest("remote.conf#CatchAll"), RsyslogDestinationPanel, unread).text).toContain("which is normal for a catch-all");
    const t = render(dest("legacy.conf#Network2"), RsyslogDestinationPanel, unread).text;
    expect(t).toContain("so they are not indexed");
    expect(t).toContain("/data/syslog/Network2/*/*_*_*.log");
  });
  it("finds a reading input right when its host_segment is the sender's folder", () => {
    const { text } = render(dest("legacy.conf#Network1"), RsyslogDestinationPanel);
    expect(text).toContain("Right");
    expect(text).not.toContain("Wrong folder");
  });
});

it("keeps the panels' settings out of the page's other settings, for their types only", () => {
  expect(rsyslogOwnKeys("rsyslogConfig")?.has("rules")).toBe(true);
  expect(rsyslogOwnKeys("rsyslogDestination")?.has("pathParts")).toBe(true);
  expect(rsyslogOwnKeys("streamDefinition")).toBeUndefined();
});

describe("TestResult", () => {
  const config = configOf(demo.byId.get(REMOTE)!);
  const now = new Date(2026, 11, 14, 9, 5);
  const show = (m: Parameters<typeof evaluate>[1]) => renderToStaticMarkup(
    <MemoryRouter><TestResult catalog={demo} instance="hf-acme-01" result={evaluate(config, m, { now })} /></MemoryRouter>,
  );
  it("names the rule that stopped the message and the file it is written to, linked", () => {
    const h = show({ fromhostIp: "10.1.1.12" });
    const t = h.replace(/<[^>]+>/g, "");
    expect(t).toContain("1 rule takes this message.");
    expect(t).toContain("The rule on line 63 stops it");
    expect(t).toContain("writes /data/syslog/firewall/new/10.1.1.12/10.1.1.12_20261214_09.log");
    expect(h).toMatch(/href="[^"]*remote\.conf%23new"[^>]*>new<\/a>/);
    expect(t).toContain("2 commented-out rules were skipped.");
  });
  it("sends anything else to the catch-all", () => {
    const t = show({ fromhostIp: "192.0.2.77" }).replace(/<[^>]+>/g, "");
    expect(t).toContain("The rule on line 127 stops it");
    expect(t).toContain("/data/syslog/catchall/192.0.2.77/");
  });
});

describe("TestResult when the tester cannot check every rule", () => {
  const base: RsyslogConfig = {
    path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], templates: [],
    rules: [], includes: [], unparsed: 0, unparsedLines: [], lint: [], notes: [],
  };
  const config: RsyslogConfig = {
    ...base,
    rules: [
      { order: 1, ruleset: "a", line: 5, filter: { kind: "expression", evaluable: false, text: "re_match($msg, 'x')" }, actions: [{ type: "file", path: "/var/log/x.log" }], stop: true },
      { order: 2, ruleset: "a", line: 6, filter: { kind: "property", property: "msg", operator: "contains_i", value: "x" }, actions: [{ type: "file", path: "/var/log/off.log" }], stop: false, disabled: true, refused: { line: 6, operator: "contains_i" }, status: "refused" },
      { order: 3, ruleset: "a", line: 7, filter: null, actions: [{ type: "dynafile", template: "Nowhere" }], stop: false },
      { order: 4, ruleset: "a", line: 8, filter: null, actions: [{ type: "file", path: "/var/log/all.log" }], stop: false },
    ],
  };
  const t = renderToStaticMarkup(
    <MemoryRouter><TestResult catalog={demo} instance="acme" result={evaluate(config, { msg: "x" }, { now: new Date(2026, 11, 14) })} /></MemoryRouter>,
  ).replace(/<[^>]+>/g, "");
  it("does not claim more than it checked", () => {
    expect(t).toContain("Of the rules the tester can check, 2 take this message.");
    expect(t).toContain("1 rule could not be checked and may take or stop it.");
    expect(t).not.toContain("No rule stops it");
  });
  it("shows the writes rsyslog turns off, and the rules it turns off", () => {
    expect(t).toContain("writes nothing: rsyslog turns this action off: no file read defines template Nowhere");
    expect(t).toContain("writes /var/log/all.log");
    expect(t).toContain("1 rule rsyslog turns off was skipped.");
  });
  it("says when a path part may differ from what rsyslog writes", () => {
    const dev: RsyslogConfig = {
      ...base,
      templates: [{ name: "Dev", line: 1, parts: [{ text: "/var/log/dev/" }, { property: "msg", regex: { pattern: "([a-z]*[0-9]*)+", submatch: 1, nomatch: "DFLT" } }] }],
      rules: [{ order: 1, ruleset: "a", line: 9, filter: null, actions: [{ type: "dynafile", template: "Dev" }], stop: false }],
    };
    const shown = renderToStaticMarkup(
      <MemoryRouter><TestResult catalog={demo} instance="acme" result={evaluate(dev, { msg: "fw01" }, { now: new Date(2026, 11, 14) })} /></MemoryRouter>,
    ).replace(/<[^>]+>/g, "");
    expect(shown).toContain("writes /var/log/dev/");
    expect(shown).toContain("Approximate: %msg:R% (its group is in a repeat, and rsyslog may take another round of it).");
  });
});

describe("RsyslogDestinationPanel on files rsyslog never writes, or its own logs", () => {
  const ent = (type: string, name: string, properties: Record<string, unknown>): Entity =>
    ({ id: `s:${type}:${name}`, instance: "s", type, name, product: "rsyslog", properties }) as unknown as Entity;
  const parts = (name: string) => [{ text: `/data/${name}/` }, { property: "hostname", host: true }, { text: ".log" }];
  const catalog = new Catalog({
    schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
    entities: [
      ent("rsyslogDestination", "/etc/rsyslog.d/t.conf#Gone", { kind: "dynafile", template: "Gone", templateMissing: true, remote: true, pathParts: [], rules: [], dynamic: [] }),
      ent("rsyslogDestination", "/etc/rsyslog.d/t.conf#own", { kind: "file", path: "/var/log/messages", remote: false, pathParts: [{ text: "/var/log/messages" }], rules: [], dynamic: [] }),
      ent("rsyslogDestination", "/etc/rsyslog.d/t.conf#Names", { kind: "dynafile", template: "Names", remote: true, pathParts: parts("nm"), hostProperty: "hostname", rules: [], dynamic: ["hostname"] }),
      ent("input", "monitor:///data/nm", { hostSegment: "3" }),
    ],
    edges: [{ from: "s:rsyslogDestination:/etc/rsyslog.d/t.conf#Names", to: "s:input:monitor:///data/nm", type: "feeds" }],
  } as unknown as CatalogBundle);
  const show = (name: string) => renderToStaticMarkup(
    <MemoryRouter><RsyslogDestinationPanel catalog={catalog} entity={catalog.byId.get(`s:rsyslogDestination:${name}`)!} /></MemoryRouter>,
  ).replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'");
  it("says rsyslog writes nothing when it cannot find the template", () => {
    const t = show("/etc/rsyslog.d/t.conf#Gone");
    expect(t).toContain("rsyslog writes nothing here");
    expect(t).toContain("No input reads these files, and rsyslog writes none of them.");
  });
  it("does not call the server's own log a gap in what devices send", () => {
    expect(show("/etc/rsyslog.d/t.conf#own")).toContain("They hold the syslog server's own messages");
  });
  it("asks for a host_regex when the name is part of a file name", () => {
    const t = show("/etc/rsyslog.d/t.conf#Names");
    expect(t).toContain("a host_regex taking the name");
    expect(t).toContain("Does not take the name");
  });
});
