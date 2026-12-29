import { describe, expect, it } from "vitest";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import {
  accessStats, appStats, deploymentServing, exposure, indexStats, licenceDaily, outputText, outputsOf, searchStats, sendersTo,
  serverChanges, summaries,
} from "./serverDetail";
import { servers } from "./servers";

describe("what a server's stacks say", () => {
  const demo = new Catalog(demoBundle());
  const rows = servers(demo);
  const sh = rows.find((r) => r.name === "9306d2af8296")!;
  const uf = rows.find((r) => r.name === "uf-linux-01")!;

  it("indexes: largest first, and those receiving nothing", () => {
    const ix = indexStats(demo, sh);
    expect(ix.length).toBe(27);
    expect(ix[0].index.name).toBe("firewall");
    expect(ix.every((s, i) => i === 0 || (ix[i - 1].sizeMB ?? -1) >= (s.sizeMB ?? -1))).toBe(true);
    expect(ix.find((s) => s.index.name === "history")!.empty).toBe(true);
    expect(ix.find((s) => s.index.name === "web")!.empty).toBe(false);
    expect(indexStats(demo, uf)).toEqual([]); // nothing built on a forwarder
  });

  it("data flow: who sends here, once each, and where it sends, the default group first", () => {
    const from = sendersTo(demo, sh);
    expect(from.map((s) => s.entity.displayName ?? s.entity.name)).toEqual(["hf-acme-01", "hf-acme-02", "web-01", "uf-linux-01", "uf-eu-01", "streamfwd-dmz-01", "uf-dmz-07"]);
    expect(from[0].kbReceived24h).toBe(17974);
    expect(from.find((s) => s.entity.name === "uf-linux-01")!.kbReceived24h).toBe(1448);
    const to = outputsOf(demo, sh);
    // Both default groups first: all data to the indexers, and as syslog to the SIEM.
    expect(to.slice(0, 2).map((e) => e.name)).toEqual(["syslog:siem_syslog", "tcpout:primary_indexers"]);
    expect(outputText(to[1])).toBe("tcpout → indexer discovery (cm1) (default, SSL, acknowledged)");
    expect(to.some((e) => e.id.startsWith("acme-ds:"))).toBe(false); // the deployment server's copies are its clients'
  });

  it("searches: scheduler totals, those needing attention and the heaviest", () => {
    const s = searchStats(demo, sh);
    // Enabled scheduled searches and scheduled views, as the Scheduler page counts them: the
    // AI Assistant's disabled search-log search is left out, the storefront's scheduled view
    // (whose one run failed) is in.
    expect(s.scheduled.length).toBe(10);
    expect(s.scheduled.some((e) => e.type === "scheduledView")).toBe(true);
    expect(s.scheduled.some((e) => e.disabled)).toBe(false);
    expect(s.failed).toBe(1);
    expect(s.correlation.length).toBe(10); // with the three Windows ESCU detections (two disabled)
    expect(s.runs).toBeGreaterThan(0);
    expect(s.problems.length).toBeGreaterThan(0);
    expect(s.heaviest.length).toBeLessThanOrEqual(5);
    expect(s.heaviest.every((h, i) => i === 0 || s.heaviest[i - 1].secs >= h.secs)).toBe(true);
  });

  it("apps once each though two stacks are built on the machine, with Splunkbase updates", () => {
    const a = appStats(demo, sh);
    expect(a.all.length).toBe(48);
    expect(new Set(a.all.map((e) => e.name)).size).toBe(a.all.length);
    expect(a.updates.map((e) => e.name)).toContain("DA-ESS-ContentUpdate");
  });

  it("summaries, access, exposure and the deployment server's side", () => {
    const m = summaries(demo, sh);
    expect(m.models.length).toBe(6);
    expect(m.summaries[0].properties!.sizeMB).toBeGreaterThanOrEqual(m.summaries[m.summaries.length - 1].properties!.sizeMB as number);
    const x = accessStats(demo, sh, demo.bundle.generatedAt);
    expect(x.method).toBe("SAML");
    expect(x.providers).toEqual(["acme_okta"]);
    expect(x.ldap).toEqual(["acme_ad"]); // set up, not in use with SAML
    expect(x.tokens.length).toBe(6);
    expect(x.expiring.every((t) => !t.disabled)).toBe(true);
    // Past their date at the build: expired, not expiring.
    expect(x.expired.map((t) => t.displayName ?? t.name).length).toBe(2);
    expect(x.expiring.length).toBe(0);
    expect(m.leftBehind.size).toBe(1);
    const e = exposure(demo, sh);
    expect([e.restDefinitions.length, e.webRules.length]).toEqual([5, 4]);
    const d = deploymentServing(demo, sh)!;
    expect(d.clients.map((c) => c.displayName)).toEqual(["acme-ds-eu", "web-01", "hf-acme-01", "hf-acme-02", "uf-eu-01", "uf-linux-01"]);
    expect(d.apps[0].clients).toBeGreaterThanOrEqual(d.apps[d.apps.length - 1].clients);
    expect(deploymentServing(demo, uf)).toBeUndefined();
  });

  it("license used a day, and changes since the build before", () => {
    const l = licenceDaily(sh)!;
    expect(l.counts.length).toBe(30);
    expect(licenceDaily(uf)).toBeUndefined();
    const c = serverChanges(demo.bundle.changes, sh)!;
    expect(c.since).toBe(demo.bundle.changes!.previousGeneratedAt);
    expect([...c.added, ...c.modified].every((id) => id.startsWith("acme:") || id.startsWith("acme-ds:"))).toBe(true);
    expect(c.modified.length).toBeGreaterThan(0);
    expect(serverChanges(demo.bundle.changes, uf)).toBeUndefined();
  });
});
