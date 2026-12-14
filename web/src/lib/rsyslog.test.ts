import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import {
  configOf, destinationOf, evaluate, filterRedacted, filterText, hostVerdict, messageProperties, pathSegments, renderTemplate,
  rulesetsOf, samplePath, selectorMatches, type RsyslogConfig, type RsyslogRule,
} from "./rsyslog";

const demo = new Catalog(demoBundle());
const entity = (id: string) => {
  const e = demo.byId.get(id);
  if (!e) throw new Error(`the demo catalog has no ${id} (run make demo)`);
  return e;
};
// template2.conf and template1.conf, as the demo build records them.
const remote = configOf(entity("acme:rsyslogConfig:/etc/rsyslog.d/remote.conf"));
const legacy = configOf(entity("acme:rsyslogConfig:/etc/rsyslog.d/legacy.conf"));
const NOW = new Date(2026, 11, 14, 9, 5); // 14 December 2026, 09:05 local time
const run = (config: RsyslogConfig, m: Parameters<typeof evaluate>[1]) => evaluate(config, m, { now: NOW });
const templates = (ev: ReturnType<typeof evaluate>) => ev.matched.flatMap((s) => s.writes.map((w) => w.template));

describe("the rsyslog tester on template2's rules", () => {
  it("sends 10.1.1.12 to new, not device44: the rule on line 63 catches it first and stops", () => {
    const ev = run(remote, { fromhostIp: "10.1.1.12" });
    expect(ev.ruleset).toBe("remoteLogging");
    expect(ev.stoppedBy?.rule.line).toBe(63);
    expect(templates(ev)).toEqual(["new"]);
    expect(ev.steps.some((s) => s.rule.line === 110)).toBe(false);
    // HOSTNAME is the sender's address when the message names no host.
    expect(ev.matched[0].writes[0].path).toBe("/data/syslog/firewall/new/10.1.1.12/10.1.1.12_20261214_09.log");
    expect(ev.matched[0].writes[0].destination).toBe("/etc/rsyslog.d/remote.conf#new");
  });

  it("sends nfw01l.domain.com to new (line 68)", () => {
    const ev = run(remote, { hostname: "nfw01l.domain.com", fromhostIp: "192.0.2.10" });
    expect(ev.stoppedBy?.rule.line).toBe(68);
    expect(templates(ev)).toEqual(["new"]);
    expect(ev.matched[0].writes[0].path).toBe("/data/syslog/firewall/new/nfw01l.domain.com/nfw01l.domain.com_20261214_09.log");
  });

  it("sends abc1-ns01 to device44 (line 112), in a folder named after FROMHOST", () => {
    const ev = run(remote, { hostname: "abc1-ns01", fromhostIp: "192.0.2.10", fromhost: "ABC1-NS01.example.net" });
    expect(ev.stoppedBy?.rule.line).toBe(112);
    expect(templates(ev)).toEqual(["device44"]);
    // preserveCase is off in template2: FROMHOST is lower-cased.
    expect(ev.matched[0].writes[0].path).toBe("/data/syslog/applications/device44/abc1-ns01.example.net/abc1-ns01.example.net_20261214_09.log");
  });

  it("files a Fortigate message under the devname it carries", () => {
    const ev = run(remote, { hostname: "fw-edge", fromhostIp: "192.0.2.20", msg: 'date=2026-12-14 devname="abcd-fw01" devid="FG100E" type="traffic"' });
    expect(ev.stoppedBy?.rule.line).toBe(82);
    expect(templates(ev)).toEqual(["FortigateDevname"]);
    expect(ev.matched[0].writes[0].path).toBe("/data/syslog/firewall/fortigate/abcd-fw01/abcd-fw01_20261214_09.log");
    expect(ev.matched[0].writes[0].missing).toEqual([]);
  });

  it("sends anything else to the catch-all", () => {
    const ev = run(remote, { hostname: "printer7", fromhostIp: "192.0.2.77", programname: "lpd", msg: "paper jam" });
    expect(ev.stoppedBy?.rule.line).toBe(127);
    expect(ev.matched.map((s) => s.rule.line)).toEqual([127]);
    expect(templates(ev)).toEqual(["CatchAll"]);
    expect(ev.matched[0].writes[0].path).toBe("/data/syslog/catchall/192.0.2.77/192.0.2.77_20261214_09.log");
    // Every enabled rule was looked at; the two commented-out ones never run.
    expect(ev.steps).toHaveLength(15);
    expect(ev.disabled).toBe(2);
    expect(ev.steps.some((s) => s.rule.line === 57 || s.rule.line === 89)).toBe(false);
    expect(ev.unknown).toEqual([]);
  });

  it("keeps going after a rule without stop (template1's catch-all writes and goes on)", () => {
    expect(rulesetsOf(legacy)).toEqual(["remoteLogging"]);
    const dev = run(legacy, { hostname: "Dev-s01" });
    expect(dev.stoppedBy?.rule.line).toBe(56);
    expect(templates(dev)).toEqual(["Network1"]);
    expect(dev.matched[0].writes[0].path).toBe("/data/syslog/Network1/Dev-s01/Dev-s01_20261214_09.log");
    const sw = run(legacy, { hostname: "core-sw1" });
    expect(templates(sw)).toEqual(["Network2"]);
    const other = run(legacy, { hostname: "router9" });
    expect(other.stoppedBy).toBeUndefined();
    expect(templates(other)).toEqual(["CatchAll"]);
    expect(other.matched[0].writes[0].path).toBe("/data/syslog/catchall/router9/router9_2026-12-14.log");
  });

  it("cannot tell about rules whose values a public catalog left out, and says so", () => {
    const redacted: RsyslogConfig = {
      ...remote,
      rules: remote.rules.map((r): RsyslogRule => {
        if (!r.filter || r.filter.kind === "selector") return r;
        const { value: _v, pattern: _p, text: _t, ...rest } = r.filter;
        void _v; void _p; void _t;
        return { ...r, filter: rest };
      }),
    };
    expect(filterRedacted(redacted.rules[1].filter)).toBe(true);
    expect(filterRedacted(remote.rules[1].filter)).toBe(false);
    expect(filterText(redacted.rules[1].filter)).toBe("fromhost-ip matches regex …");
    const ev = run(redacted, { fromhostIp: "10.1.1.12" });
    expect(ev.unknown.length).toBe(14);
    expect(ev.unknown[0].why).toBe("what it compares with is left out of this catalog");
    // The selector names no one and stays: the catch-all still matches.
    expect(ev.stoppedBy?.rule.line).toBe(127);
  });
});

describe("filters the tester evaluates", () => {
  const rule = (order: number, ruleset: string, filter: RsyslogRule["filter"], actions: RsyslogRule["actions"]): RsyslogRule =>
    ({ order, ruleset, line: order * 10, filter, actions, stop: (actions ?? []).some((a) => a.type === "stop") });
  const base: RsyslogConfig = {
    path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], templates: [],
    rules: [], includes: [], unparsed: 0, unparsedLines: [], lint: [], notes: [],
  };
  const file = (path: string) => ({ type: "file", path, destination: `/etc/rsyslog.d/t.conf#${path}` });

  it("compares as rsyslog does: case, negation, starts and ends, empty", () => {
    const config: RsyslogConfig = {
      ...base,
      rules: [
        rule(1, "a", { kind: "property", property: "programname", operator: "isequal", value: "sshd" }, [file("/var/log/1")]),
        rule(2, "a", { kind: "property", property: "msg", operator: "contains", value: "FAILED", ignoreCase: true }, [file("/var/log/2")]),
        rule(3, "a", { kind: "property", property: "hostname", operator: "startswith", value: "web", negate: true }, [file("/var/log/3")]),
        rule(4, "a", { kind: "property", property: "msg", operator: "isempty" }, [file("/var/log/4")]),
        rule(5, "a", { kind: "property", property: "source", operator: "endswith", value: ".example.com" }, [file("/var/log/5")]),
      ],
    };
    const lines = (m: Parameters<typeof evaluate>[1]) => run(config, m).matched.map((s) => s.rule.line);
    expect(lines({ programname: "sshd", msg: "Password failed for x", hostname: "web1.example.com" })).toEqual([10, 20, 50]);
    expect(lines({ programname: "cron", msg: "", hostname: "db1" })).toEqual([30, 40]);
  });

  it("evaluates an expression only when the build marked it evaluable", () => {
    const config: RsyslogConfig = {
      ...base,
      rules: [
        rule(1, "a", { kind: "expression", text: "$fromhost-ip == '10.0.0.1' and $programname == 'x'", match: "all", evaluable: true, conditions: [
          { property: "fromhost-ip", operator: "isequal", value: "10.0.0.1" }, { property: "programname", operator: "isequal", value: "x" }] }, [file("/var/log/all")]),
        rule(2, "a", { kind: "expression", text: "re_match($msg, 'a+') or $msg contains 'b'", match: "any", evaluable: true, conditions: [
          { property: "msg", operator: "ereregex", value: "a+", pattern: "a+" }, { property: "msg", operator: "contains", value: "b" }] }, [file("/var/log/any")]),
        rule(3, "a", { kind: "expression", text: "$!foo == 'x'", conditions: null, evaluable: false }, [file("/var/log/json")]),
      ],
    };
    const ev = run(config, { fromhostIp: "10.0.0.1", programname: "x", msg: "xbx" });
    expect(ev.matched.map((s) => s.rule.line)).toEqual([10, 20]);
    expect(ev.unknown.map((s) => [s.rule.line, s.why])).toEqual([[30, "its expression is more than the tester evaluates"]]);
    expect(run(config, { fromhostIp: "10.0.0.2", programname: "x", msg: "zzz" }).matched).toEqual([]);
  });

  it("evaluates facility and severity selectors", () => {
    expect(selectorMatches("*.*", "local3", "debug")).toBe(true);
    expect(selectorMatches("*.info;mail.none", "mail", "err")).toBe(false);
    expect(selectorMatches("*.info;mail.none", "user", "notice")).toBe(true);
    expect(selectorMatches("*.info", "user", "debug")).toBe(false);
    expect(selectorMatches("kern.=crit", "kern", "err")).toBe(false);
    expect(selectorMatches("kern.=crit", "kern", "crit")).toBe(true);
    expect(selectorMatches("*.*;*.!debug", "user", "debug")).toBe(false);
    expect(selectorMatches("mail,news.err", "news", "alert")).toBe(true);
    expect(selectorMatches("bogus.info", "user", "info")).toBeUndefined();
    const config: RsyslogConfig = { ...base, rules: [rule(1, "a", { kind: "selector", text: "mail.err", all: false }, [file("/var/log/mail")])] };
    // A message with no priority is user.notice.
    expect(run(config, {}).matched).toEqual([]);
    expect(run(config, { facility: "mail", severity: "crit" }).matched).toHaveLength(1);
  });

  it("runs a called ruleset there and then: its stop ends the message unless it has its own queue", () => {
    const rules = [
      rule(1, "in", null, [{ type: "call", ruleset: "sub" }]),
      rule(2, "in", null, [file("/var/log/after")]),
      rule(3, "sub", null, [file("/var/log/sub"), { type: "stop" }]),
    ];
    const sync = run({ ...base, rules, rulesets: [{ name: "in" }, { name: "sub" }] }, {});
    expect(sync.ruleset).toBe("in");
    expect(sync.matched.flatMap((s) => s.writes.map((w) => w.path))).toEqual(["/var/log/sub"]);
    expect(sync.stoppedBy?.rule.line).toBe(30);
    expect(sync.steps.find((s) => s.rule.line === 30)?.calledFrom).toBe(10);
    const queued = run({ ...base, rules, rulesets: [{ name: "in" }, { name: "sub", queue: true }] }, {});
    expect(queued.matched.flatMap((s) => s.writes.map((w) => w.path))).toEqual(["/var/log/sub", "/var/log/after"]);
    expect(queued.stoppedBy).toBeUndefined();
    // A ruleset that calls itself ends.
    const loop = run({ ...base, rules: [rule(1, "in", null, [{ type: "call", ruleset: "in" }])] }, {});
    expect(loop.steps.length).toBeLessThan(20);
  });

  it("starts at the ruleset a listener names, else at the first rule's", () => {
    expect(rulesetsOf({ ...base, listeners: [{ protocol: "udp", port: "514", ruleset: "remote" }], rules: [rule(1, "other", null, [])] })).toEqual(["remote", "other"]);
    expect(rulesetsOf(base)).toEqual(["RSYSLOG_DefaultRuleset"]);
  });
});

describe("paths a template writes", () => {
  const fortigate = remote.templates.find((t) => t.name === "FortigateDevname")!;
  const props = messageProperties({ msg: "no device name here" });

  it("uses the regex's no-match value when the message does not match", () => {
    expect(renderTemplate(fortigate.parts!, props, NOW).text).toBe("/data/syslog/firewall/fortigate/**NO MATCH**/**NO MATCH**_20261214_09.log");
  });

  it("lists what it cannot fill in", () => {
    const r = renderTemplate([{ text: "/x/" }, { property: "$myhostname" }, { text: "/" }, { property: "msg", regex: { pattern: null, nomatch: "DFLT" } }], props, NOW);
    expect(r.text).toBe("/x/%$myhostname%/%msg:R%");
    expect(r.missing).toEqual(["%$myhostname% (the tester does not fill it in)", "the regex on %msg% (left out of this catalog)"]);
  });

  it("applies secpath, case and character positions", () => {
    const p = messageProperties({ hostname: "A/B", msg: "abcdefgh" });
    expect(renderTemplate([{ property: "hostname", secpath: "replace", options: "secpath-replace" }], p, NOW).text).toBe("A_B");
    expect(renderTemplate([{ property: "hostname", options: "secpath-drop,lowercase" }], p, NOW).text).toBe("ab");
    expect(renderTemplate([{ property: "msg", from: "2", to: "4" }], p, NOW).text).toBe("bcd");
    expect(renderTemplate([{ property: "$now" }, { text: " " }, { property: "$qhour" }, { text: " " }, { property: "timereported", options: "date-year" }], p, NOW).text).toBe("2026-12-14 00 2026");
    expect(renderTemplate([{ property: "msg", regex: { pattern: "z+", nomatch: "FIELD" } }], p, NOW).text).toBe("abcdefgh");
    expect(renderTemplate([{ property: "msg", regex: { pattern: "z+", nomatch: "ZERO" } }], p, NOW).text).toBe("0");
  });
});

describe("destinations and the inputs that read them", () => {
  const device78 = destinationOf(entity("acme:rsyslogDestination:/etc/rsyslog.d/remote.conf#device78"));
  const input = (props: Record<string, unknown>): Entity => ({ id: "x:input:m", type: "input", name: "m", product: "splunk", instance: "x", properties: props }) as unknown as Entity;

  it("marks the folder named after the sender", () => {
    const segs = pathSegments(device78.pathParts);
    expect(segs.map((s) => s.text)).toEqual(["data", "syslog", "router", "device78", "%HOSTNAME%", "%HOSTNAME%_%$YEAR%%$MONTH%%$DAY%_%$HOUR%.log"]);
    expect(segs.findIndex((s) => s.host) + 1).toBe(device78.hostSegment);
    expect(samplePath(device78.pathParts)).toBe("/data/syslog/router/device78/h0st/h0st_20260102_03.log");
  });

  it("says whether an input's host_segment or host_regex names the sender's folder", () => {
    const none = new Set<string>();
    // The demo's deployment app sets host_segment = 4 on this folder: wrong.
    const reader = [...demo.edgesFrom(entityId("device78"))].map((x) => demo.byId.get(x.to)!).find((e) => e.type === "input")!;
    expect(hostVerdict(reader, device78, none)).toEqual({ verdict: "wrong", setting: "host_segment = 4" });
    expect(hostVerdict(input({ hostSegment: "5" }), device78, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "^/data/syslog/router/device78/([^/]+)/" }), device78, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "^/data/([^/]+)/" }), device78, none).verdict).toBe("wrong");
    expect(hostVerdict(input({ hostRegex: "(" }), device78, none).verdict).toBe("unknown");
    expect(hostVerdict(input({}), device78, none)).toEqual({ verdict: "unset", setting: "neither" });
    expect(hostVerdict(input({ sourcetype: "syslog" }), device78, new Set(["syslog"])).verdict).toBe("fromEvent");
  });
});

function entityId(template: string) {
  return `acme:rsyslogDestination:/etc/rsyslog.d/remote.conf#${template}`;
}
