import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { Catalog } from "../lib/catalog";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { configOf, evaluate } from "../lib/rsyslog";
import { RsyslogConfigPanel, RsyslogDestinationPanel, rsyslogOwnKeys, TestResult } from "./RsyslogPanel";

const demo = new Catalog(demoBundle());
const REMOTE = "acme:rsyslogConfig:/etc/rsyslog.d/remote.conf";
const dest = (name: string) => `acme:rsyslogDestination:/etc/rsyslog.d/${name}`;

function render(id: string, Panel: typeof RsyslogConfigPanel) {
  const entity = demo.byId.get(id);
  expect(entity, id).toBeDefined();
  const html = renderToStaticMarkup(<MemoryRouter><Panel catalog={demo} entity={entity!} /></MemoryRouter>);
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
    expect(render(dest("remote.conf#CatchAll"), RsyslogDestinationPanel).text).toContain("which is normal for a catch-all");
    const t = render(dest("legacy.conf#Network2"), RsyslogDestinationPanel).text;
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
    <MemoryRouter><TestResult catalog={demo} instance="acme" result={evaluate(config, m, { now })} /></MemoryRouter>,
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
