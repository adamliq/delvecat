import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import {
  configOf, destinationOf, evaluate, filterRedacted, filterText, hostSamples, hostVerdict, messageProperties, pathSegments, receivedText, renderTemplate,
  rulesetsOf, samplePath, selectorMatches, sharedPcre, usesPriority, type RsyslogConfig, type RsyslogDestination, type RsyslogRule,
} from "./rsyslog";
import { searchableProperties } from "./search";

const demo = new Catalog(demoBundle());
const entity = (id: string) => {
  const e = demo.byId.get(id);
  if (!e) throw new Error(`the demo catalog has no ${id} (run make demo)`);
  return e;
};
// template2.conf and template1.conf, as the demo build records them.
const remote = configOf(entity("hf-acme-01:rsyslogConfig:/etc/rsyslog.d/remote.conf"));
const legacy = configOf(entity("hf-acme-01:rsyslogConfig:/etc/rsyslog.d/legacy.conf"));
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

  it("matches the Fortigate rule on the message's bytes, as rsyslog does: [^-]{4} does not take Bür1", () => {
    const line82 = (msg: string) => run(remote, { hostname: "fw-edge", fromhostIp: "192.0.2.20", msg }).steps.find((s) => s.rule.line === 82)?.result;
    expect(line82('date=2026-12-14 devname="Bxr1-FW01" devid=FG100')).toBe("match");
    expect(line82('date=2026-12-14 devname="Bür1-FW01" devid=FG100')).toBe("no");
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

  it("cuts positions as rsyslog's msg.c does: in bytes, nothing past the end, to before from swapped", () => {
    const at = (msg: string, from: string, to: string, options?: string) => renderTemplate([{ property: "msg", from, to, options }], messageProperties({ msg }), NOW);
    expect(at("abcdefghijkl", "10", "5").text).toBe("efghij");
    expect(at("abc", "10", "12", "fixed-width").text).toBe("");
    expect(at("abc", "2", "6", "fixed-width").text).toBe("bc   ");
    expect(at("über", "1", "3").text).toBe("üb");
    expect(at("😀", "1", "1").text).toBe("\ufffd"); // one byte of four, never a lone surrogate
    // fixed-width to $ (ten million in rsyslog) no longer builds a string that long
    const wide = at("abc", "1", "$", "fixed-width");
    expect(wide.text).toHaveLength(1024);
    expect(wide.missing).toEqual(["the blanks fixed-width adds to %msg% past 1,024 characters"]);
    expect(at("abc", "1", "300000000", "fixed-width").text).toHaveLength(1024);
    const config: RsyslogConfig = {
      path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], unparsed: 0, unparsedLines: [],
      includes: [], lint: [], notes: [],
      templates: [{ name: "Cols", line: 1, parts: [{ text: "/var/log/cols/" }, { property: "programname", from: "1", to: "$", options: "fixed-width" }, { text: ".log" }] }],
      rules: [{ order: 0, ruleset: "RSYSLOG_DefaultRuleset", line: 2, filter: null, actions: [{ type: "dynafile", template: "Cols" }], stop: false }],
    };
    expect(run(config, { programname: "sshd", msg: "hi" }).matched[0].writes[0].path).toBe(`/var/log/cols/sshd${" ".repeat(1020)}.log`);
  });

  it("writes an empty value when the regex matches but its group took no part, whatever the no-match setting", () => {
    const p = messageProperties({ msg: "fw-core" });
    for (const nomatch of ["DFLT", "ZERO", "FIELD", "BLANK"]) {
      const r = renderTemplate([{ text: "/var/log/" }, { property: "msg", regex: { pattern: "(fw|sw)([0-9]+)?", submatch: 2, nomatch } }, { text: "/x.log" }], p, NOW);
      expect(r.text, nomatch).toBe("/var/log//x.log");
    }
  });

  it("says a group in a repeat is approximate: glibc may take another round of it", () => {
    const r = renderTemplate([{ property: "hostname", regex: { pattern: "([a-z]*[0-9]*)+", submatch: 1, nomatch: "DFLT" } }], messageProperties({ hostname: "fw01" }), NOW);
    expect(r.approximate).toEqual(["%hostname:R% (its group is in a repeat, and rsyslog may take another round of it)"]);
    expect(renderTemplate([{ property: "hostname", regex: { pattern: "([a-z]+)[0-9]*", submatch: 1, nomatch: "DFLT" } }], messageProperties({ hostname: "fw01" }), NOW).approximate).toEqual([]);
  });

  it("runs match N within one budget, however large N is", () => {
    const t0 = performance.now();
    const r = renderTemplate([{ property: "msg", regex: { pattern: "a|a.*b", submatch: 0, nomatch: "DFLT", match: 999999999 } }], messageProperties({ msg: "a".repeat(10_000) }), NOW);
    expect(r.missing).toEqual(["the regex on %msg% (running it on this value would take too long here)"]);
    expect(renderTemplate([{ property: "msg", regex: { pattern: "[0-9]+", submatch: 0, nomatch: "DFLT", match: 1 } }], messageProperties({ msg: "a1b22" }), NOW).text).toBe("22");
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});

describe("the message as rsyslog takes it in", () => {
  it("writes control characters as #ooo and drops a last line break, as rsyslog does by default", () => {
    expect(messageProperties({ msg: "a\tb\nc\n" }).msg).toBe("a#011b#012c");
    expect(receivedText("a\tb", { escapeControlCharactersOnReceive: "off" })).toBe("a\tb");
    expect(receivedText("a\tb\nc", { escapeControlCharacterTab: "off" })).toBe("a\tb#012c");
    expect(receivedText("a\n", { dropTrailingLfOnReception: "off" })).toBe("a#012");
    expect(receivedText("a\tü", { controlCharacterEscapePrefix: "^", escape8BitCharactersOnReceive: "on" })).toBe("a^011^303^274");
  });

  it("tests rules and cuts on that text", () => {
    const config: RsyslogConfig = {
      path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], unparsed: 0, unparsedLines: [],
      includes: [], lint: [], notes: [],
      templates: [{ name: "F", line: 1, parts: [{ text: "/var/log/f/" }, { property: "msg", from: "F,9", to: "2" }, { text: ".log" }] }],
      rules: [
        { order: 0, ruleset: "RSYSLOG_DefaultRuleset", line: 2, filter: null, actions: [{ type: "dynafile", template: "F" }], stop: false },
        { order: 1, ruleset: "RSYSLOG_DefaultRuleset", line: 3, filter: { kind: "property", property: "msg", operator: "contains", value: "#011" }, actions: [{ type: "file", path: "/var/log/tab.log" }], stop: false },
      ],
    };
    const ev = run(config, { msg: "a\tb" });
    expect(ev.steps.map((s) => [s.rule.line, s.result, s.writes.map((w) => w.path)])).toEqual([[2, "match", ["/var/log/f/**FIELD NOT FOUND**.log"]], [3, "match", ["/var/log/tab.log"]]]);
    const asTyped = run({ ...config, globals: { escapeControlCharactersOnReceive: "off" } }, { msg: "a\tb" });
    expect(asTyped.steps.map((s) => [s.rule.line, s.result, s.writes.map((w) => w.path)])).toEqual([[2, "match", ["/var/log/f/b.log"]], [3, "no", []]]);
  });

  it("folds case for ASCII letters only, as rsyslog in the C locale", () => {
    const config: RsyslogConfig = {
      path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], unparsed: 0, unparsedLines: [],
      includes: [], lint: [], notes: [], templates: [],
      rules: [{ order: 0, ruleset: "RSYSLOG_DefaultRuleset", line: 2, filter: { kind: "property", property: "msg", operator: "contains", value: "fehler: übertragung", ignoreCase: true }, actions: [{ type: "file", path: "/x" }], stop: false }],
    };
    expect(run(config, { msg: "FEHLER: ÜBERTRAGUNG" }).steps[0].result).toBe("no");
    expect(run(config, { msg: "FEHLER: übertragung" }).steps[0].result).toBe("match");
    expect(renderTemplate([{ property: "msg", options: "uppercase" }], messageProperties({ msg: "fw-ü" }), NOW).text).toBe("FW-ü");
  });
});

describe("destinations and the inputs that read them", () => {
  const device78 = destinationOf(entity("hf-acme-01:rsyslogDestination:/etc/rsyslog.d/remote.conf#device78"));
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
  return `hf-acme-01:rsyslogDestination:/etc/rsyslog.d/remote.conf#${template}`;
}

describe("the tester as rsyslog runs a configuration", () => {
  const base: RsyslogConfig = {
    path: "/etc/rsyslog.d/t.conf", listeners: [], globals: {}, globalLines: {}, modules: [], rulesets: [], templates: [],
    rules: [], includes: [], unparsed: 0, unparsedLines: [], lint: [], notes: [],
  };
  const rule = (order: number, ruleset: string, filter: RsyslogRule["filter"], actions: RsyslogRule["actions"], extra: Partial<RsyslogRule> = {}): RsyslogRule =>
    ({ order, ruleset, line: order * 10, filter, actions, stop: (actions ?? []).some((a) => a.type === "stop"), ...extra });
  const file = (path: string) => ({ type: "file", path });
  const paths = (ev: ReturnType<typeof evaluate>) => ev.matched.flatMap((s) => s.writes.map((w) => w.off ? `off:${w.off}` : w.path));

  it("never runs a configuration's regex in a backtracking engine", () => {
    const config: RsyslogConfig = {
      ...base,
      rules: [rule(1, "a", { kind: "property", property: "msg", operator: "ereregex", value: "^([a-zA-Z0-9]+ ?)*$", pattern: "^([a-zA-Z0-9]+ ?)*$" }, [file("/var/log/w")])],
      templates: [{ name: "T", line: 1, parts: [{ text: "/x/" }, { property: "msg", regex: { pattern: "^(a+)+$", nomatch: "DFLT" } }] }],
    };
    const t0 = performance.now();
    expect(run(config, { msg: `${"a".repeat(3000)}!` }).matched).toEqual([]);
    expect(renderTemplate(config.templates[0].parts!, messageProperties({ msg: `${"a".repeat(3000)}!` }), NOW).text).toBe("/x/**NO MATCH**");
    const dest = { pathParts: [{ text: "/d/" }, { property: "hostname", host: true }, { text: "/x.log" }], hostSegment: 2, hostProperty: "hostname", dynamic: [], rules: [], lint: [], notes: [] };
    const input = { id: "x:input:m", type: "input", name: "m", instance: "x", properties: { hostRegex: "^(/|d|(/d)+)+$x" } } as unknown as Entity;
    expect(hostVerdict(input, dest, new Set()).verdict).toBe("wrong");
    expect(performance.now() - t0).toBeLessThan(3000);
  });

  it("starts at the default ruleset when a listener names none", () => {
    const config: RsyslogConfig = {
      ...base,
      listeners: [{ protocol: "udp", port: "514" }],
      rulesets: [{ name: "archive" }],
      rules: [rule(1, "archive", null, [file("/var/log/archive.log")]), rule(2, "RSYSLOG_DefaultRuleset", { kind: "selector", text: "*.*", all: true }, [file("/var/log/remote.log")])],
    };
    expect(rulesetsOf(config)[0]).toBe("RSYSLOG_DefaultRuleset");
    expect(paths(run(config, { msg: "x" }))).toEqual(["/var/log/remote.log"]);
  });

  it("compares ruleset names without regard to case, for listeners and calls", () => {
    const config: RsyslogConfig = {
      ...base,
      listeners: [{ protocol: "udp", port: "514", ruleset: "remotelogging" }],
      rulesets: [{ name: "RemoteLogging" }, { name: "archive" }],
      rules: [rule(1, "RemoteLogging", null, [{ type: "call", ruleset: "Archive" }]), rule(2, "archive", null, [file("/var/log/a.log"), { type: "stop" }]), rule(3, "RemoteLogging", null, [file("/var/log/after.log")])],
    };
    expect(rulesetsOf(config)).toEqual(["remotelogging", "archive"]);
    const ev = run(config, { msg: "x" });
    expect(paths(ev)).toEqual(["/var/log/a.log"]);
    expect(ev.stoppedBy?.rule.line).toBe(20);
  });

  it("finds templates as rsyslog does: by exact name, defined before the rule, or in another file read", () => {
    const tpl = (name: string, line: number, text: string) => ({ name, line, text, parts: [{ text }] });
    const config: RsyslogConfig = {
      ...base,
      templates: [tpl("Network1", 1, "/net1.log"), tpl("Later", 90, "/later.log"), tpl("Spaced ", 2, "/spaced.log")],
      rules: [
        rule(1, "a", null, [{ type: "dynafile", template: "network1" }]),
        rule(2, "a", null, [{ type: "dynafile", template: "Later" }]),
        rule(3, "a", null, [{ type: "dynafile", template: "Elsewhere" }]),
        rule(4, "a", null, [{ type: "dynafile", template: "Spaced" }]),
        rule(5, "a", null, [{ type: "file", path: "/var/log/f.log", format: "NoFormat" }]),
        rule(6, "a", null, [{ type: "dynafile", template: "Network1" }]),
      ],
    };
    expect(paths(run(config, {}))).toEqual([
      "off:rsyslog turns this action off: no file read defines template network1",
      "off:rsyslog turns this action off: template Later is defined only further down (line 90)",
      "off:rsyslog turns this action off: no file read defines template Elsewhere",
      'off:rsyslog turns this action off: the template on line 2 is named "Spaced ", with a blank',
      "off:rsyslog turns this action off: no file read defines template NoFormat",
      "/net1.log",
    ]);
    const withOthers = evaluate(config, {}, { now: NOW, templates: [tpl("Elsewhere", 3, "/other-file.log")] });
    expect(paths(withOthers)[2]).toBe("/other-file.log");
  });

  it("asks for facility and severity whenever a rule looks at them", () => {
    const fac: RsyslogConfig = { ...base, rules: [rule(1, "a", { kind: "property", property: "syslogfacility-text", operator: "isequal", value: "local7" }, [file("/var/log/l7.log")])] };
    const sev: RsyslogConfig = { ...base, rules: [rule(1, "a", { kind: "expression", match: "all", evaluable: true, conditions: [{ property: "syslogseverity-text", operator: "isequal", value: "err" }] }, [file("/var/log/err.log")])] };
    const all: RsyslogConfig = { ...base, rules: [rule(1, "a", { kind: "selector", text: "*.*", all: true }, [file("/var/log/all.log")])] };
    expect([usesPriority(fac), usesPriority(sev), usesPriority(all)]).toEqual([true, true, false]);
    expect(paths(run(fac, { facility: "local7" }))).toEqual(["/var/log/l7.log"]);
    expect(paths(run(sev, { severity: "err" }))).toEqual(["/var/log/err.log"]);
    expect(paths(run(sev, { severity: "info" }))).toEqual([]);
  });

  it("formats rfc3339 dates in local time with the offset, as rsyslog does", () => {
    const tz = process.env.TZ;
    try {
      process.env.TZ = "Australia/Sydney";
      const now = new Date(2026, 11, 14, 9, 5);
      const p = messageProperties({ hostname: "web1" });
      const part = (options: string) => [{ property: "timegenerated", from: "1", to: "10", options }];
      expect(renderTemplate([{ text: "/r/" }, ...part("date-rfc3339"), { text: ".log" }], p, now).text).toBe("/r/2026-12-14.log");
      expect(renderTemplate([{ property: "timegenerated", options: "date-rfc3339" }], p, now).text).toBe("2026-12-14T09:05:00.000000+11:00");
      expect(renderTemplate([{ property: "timegenerated", options: "date-rfc3339,date-utc" }], p, now).text).toBe("2026-12-13T22:05:00.000000Z");
      expect(renderTemplate([{ property: "timereported" }], p, now).text).toBe("Dec 14 09:05:00");
      // Not an rsyslog option: listed, not made up.
      expect(renderTemplate([{ property: "timegenerated", options: "date-iso" }], p, now).missing).toHaveLength(1);
    } finally {
      if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz;
    }
  });

  it("matches a newline with . and takes the longest match, as glibc does", () => {
    const config: RsyslogConfig = { ...base, rules: [rule(1, "a", { kind: "property", property: "msg", operator: "regex", value: "error.*timeout", pattern: "error.*timeout" }, [file("/var/log/t.log")])] };
    expect(paths(run(config, { msg: "error in session\nread timeout" }))).toEqual(["/var/log/t.log"]);
    const part = { property: "msg", regex: { pattern: "id=([0-9]+|[0-9]+-[0-9]+)", submatch: 1, nomatch: "DFLT" } };
    expect(renderTemplate([part], messageProperties({ msg: "device id=12-34 up" }), NOW).text).toBe("12-34");
    // Match number 1: the next one, searched for behind the end of the first.
    expect(renderTemplate([{ property: "msg", regex: { pattern: "[0-9]+", match: 1, nomatch: "DFLT" } }], messageProperties({ msg: "a1 b22 c333" }), NOW).text).toBe("22");
  });

  it("cuts fields and positions as rsyslog does", () => {
    const p = messageProperties({ msg: "a;bb;ccc", hostname: "./" });
    expect(renderTemplate([{ property: "msg", from: "F,59", to: "2" }], p, NOW).text).toBe("bb");
    expect(renderTemplate([{ property: "msg", from: "F,59", to: "9" }], p, NOW).text).toBe("**FIELD NOT FOUND**");
    expect(renderTemplate([{ property: "msg", from: "3", to: "$" }], p, NOW).text).toBe("bb;ccc");
    expect(renderTemplate([{ property: "msg", from: "3", to: "1", options: "pos-end-relative" }], p, NOW).text).toBe("ccc");
    expect(renderTemplate([{ property: "msg", from: "1", to: "10", options: "fixed-width" }], p, NOW).text).toBe("a;bb;ccc  ");
    expect(renderTemplate([{ property: "hostname", options: "secpath-drop" }], p, NOW).text).toBe("_");
  });

  it("skips rules rsyslog turns off, and counts them apart from commented-out ones", () => {
    const config: RsyslogConfig = {
      ...base,
      rules: [
        rule(1, "a", { kind: "property", property: "msg", operator: "Contains", value: "x" }, [file("/var/log/off.log")], { disabled: true, refused: { line: 10, operator: "Contains" }, status: "refused" }),
        rule(2, "a", null, [file("/var/log/on.log")], { disabled: true }),
        rule(3, "a", null, [file("/var/log/rest.log")]),
      ],
    };
    const ev = run(config, { msg: "x" });
    expect(paths(ev)).toEqual(["/var/log/rest.log"]);
    expect([ev.refused, ev.disabled]).toEqual([1, 1]);
  });

  it("keeps going on odd shapes from a shared catalog", () => {
    const odd = {
      id: "x:rsyslogConfig:/odd.conf", type: "rsyslogConfig", name: "/odd.conf", instance: "x",
      properties: {
        listeners: [{ port: 5 }, null, "x"], globals: { preserveCase: 1, bad: { a: 1 } },
        templates: [{ name: "T", parts: [null, { text: 5 }, { property: 7 }] }, { name: 3 }],
        rules: [
          { order: 1, line: 1, filter: { kind: "property", property: 5, operator: "isequal", value: 3 }, actions: { type: "file" } },
          { order: 2, line: 2, filter: { kind: "expression", conditions: { a: 1 } }, actions: [{ type: "dynafile", template: "T" }] },
          { order: 3, line: 3, filter: { kind: "selector", text: 5 }, actions: [null] },
          { order: 4, line: 4, filter: { kind: "expression", match: "all", evaluable: true, conditions: [null, { property: "msg", operator: "contains", value: "x" }] }, actions: [] },
        ],
        lint: [{ message: 5 }, { message: "ok" }],
      },
    } as unknown as Entity;
    const config = configOf(odd);
    expect(config.listeners[0].protocol).toBe("?");
    expect(config.globals).toEqual({ preserveCase: "1" });
    expect(config.lint).toHaveLength(1);
    expect(() => run(config, { msg: "x", hostname: "h" })).not.toThrow();
    expect(config.rules.map((r) => filterText(r.filter))).toHaveLength(4);
    const dest = destinationOf({ ...odd, type: "rsyslogDestination", properties: { pathParts: [5, { property: "hostname", host: "yes" }], rules: "x" } } as unknown as Entity);
    expect(dest.pathParts).toEqual([{ text: undefined, property: "hostname", options: undefined, secpath: undefined, regex: undefined, from: undefined, to: undefined, host: false }]);
    expect(searchableProperties({ ...odd, type: "rsyslogDestination", properties: { rules: [{ filter: { value: "a", conditions: { b: 1 } } }] } } as unknown as Entity).filterValues).toEqual(["a"]);
  });
});

describe("the host an input gives, as the build's check decides", () => {
  // The build's test_host_regex_is_tried_on_real_looking_names, on the same path.
  const byIp: RsyslogDestination = {
    kind: "dynafile", hostProperty: "fromhost-ip", hostSegment: 4, dynamic: ["fromhost-ip", "$year"], rules: [], lint: [], notes: [],
    pathParts: [{ text: "/data/syslog/ip/" }, { property: "fromhost-ip", host: true }, { text: "/" }, { property: "$year" }, { text: ".log" }],
  };
  const inName: RsyslogDestination = {
    kind: "dynafile", hostProperty: "hostname", dynamic: ["hostname"], rules: [], lint: [], notes: [],
    pathParts: [{ text: "/data/syslog/nm/" }, { property: "hostname", host: true }, { text: ".log" }],
  };
  const input = (props: Record<string, unknown>) => ({ id: "x:input:m", type: "input", name: "m", instance: "x", properties: props }) as unknown as Entity;
  const none = new Set<string>();

  it.each([
    ["^/data/syslog/ip/(\\d+\\.\\d+\\.\\d+\\.\\d+)/", "right"],
    ["/ip/(?<host>[^/]+)/", "right"],
    ["/ip/(?P<host>[^/]+)/", "right"],
    ["(?i)/IP/([^/]+)/", "right"],
    ["^/data/syslog/(ip)/", "wrong"],
    ["^/data/syslog/ip/(\\d+)\\.", "wrong"],
    ["^/data/syslog/ip/[^/]+/(\\d+)", "wrong"],
    ["(?<=ip/)([^/]+)(?=/)", "right"],
    ["^/data/syslog/ip/(?:[^/]+)/", "wrong"],
    ["^/data/syslog/ip/([[:digit:].]+)/", "unknown"],
    ["^/data/syslog/(ip)/[[:digit:]]", "unknown"],
    ["^/data/syslog/(ip)/\\1", "unknown"],
    ["^/data/syslog/(ip)/\\K", "unknown"],
    ["^/data/syslog/(?|(ip)|(x))/", "unknown"],
    ["^/data/syslog/(ip)/[0-9]++", "unknown"],
    ["^/data/syslog/(ip)/x{,64}", "unknown"],
    ["^/data/syslog/(ip)/x{,}", "unknown"],
    ["^(?=/data/syslog/(ip)/)", "unknown"],
    ["\\_?/(ip)/", "wrong"],
    ["^(?:.|.)*/x/([^/]+)/", "wrong"],
    ["^/data/syslog/ip/([^/]+)/(?:(?:(?:){1000}){1000}){1000}", "unknown"],
    ["(", "unknown"],
  ])("host_regex %s is %s", (regex, verdict) => {
    expect(hostVerdict(input({ hostRegex: regex }), byIp, none).verdict).toBe(verdict);
  });

  it("needs a host_regex when the name is part of a file name", () => {
    expect(hostVerdict(input({ hostSegment: "4" }), inName, none).verdict).toBe("wrong");
    expect(hostVerdict(input({}), inName, none).verdict).toBe("unset");
    expect(hostVerdict(input({ hostRegex: "^/data/syslog/nm/(.+)\\.log$" }), inName, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "/nm/([^/.]+)" }), inName, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "/(nm)/" }), inName, none).verdict).toBe("wrong");
  });

  it("takes the sender's name from wherever the path writes it again (template2's device44)", () => {
    const device44: RsyslogDestination = {
      kind: "dynafile", hostProperty: "fromhost", hostSegment: 5, dynamic: ["fromhost", "$year"], rules: [], lint: [], notes: [],
      pathParts: [{ text: "/data/syslog/applications/device44/" }, { property: "FROMHOST", host: true }, { text: "/" }, { property: "FROMHOST", sameHost: true },
        { text: "_" }, { property: "$YEAR" }, { property: "$MONTH" }, { property: "$DAY" }, { text: "_" }, { property: "$HOUR" }, { text: ".log" }],
    };
    expect(hostSamples(device44)[0]).toEqual({ path: "/data/syslog/applications/device44/fw01/fw01_20260102_03.log", spans: [[35, 39], [40, 44]] });
    expect(hostVerdict(input({ hostRegex: "/device44/[^/]+/([^/_]+)_\\d+" }), device44, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "([^/_]+)_\\d{8}_\\d\\d\\.log$" }), device44, none).verdict).toBe("right");
    expect(hostVerdict(input({ hostRegex: "/(device44)/" }), device44, none).verdict).toBe("wrong");
  });

  // The build's test_host_regex_reads_letters_as_pcre_and_the_page_do, on the same paths.
  it.each([
    ["/data/syslog/außen/", "/messages.log", "(?i)^/data/syslog/[a-z]+/([a-z0-9.-]+)/", "wrong"],
    ["/data/syslog/außen/", ".log", "(?i)/([a-z0-9.-]+)\\.log$", "right"],
    ["/var/log/İstanbul/", "/messages.log", "(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", "wrong"],
    ["/var/log/ﬁles/", "/messages.log", "(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", "wrong"],
    ["/var/log/Files/", "/messages.log", "(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", "right"],
    ["/var/log/remote/", "/sécurité.log", "/([^/]+)/\\w+\\.log$", "wrong"],
    ["/var/log/remote/", "/securite.log", "/([^/]+)/\\w+\\.log$", "right"],
    ["/srv/rsyslog/Geräte/", "/messages.log", "^(?:/\\w+){3}/([\\w.-]+)", "wrong"],
    ["/srv/rsyslog/Gerate/", "/messages.log", "^(?:/\\w+){3}/([\\w.-]+)", "right"],
    ["/srv/rsyslog/Geräte/", "/messages.log", "(?i)^(?:/\\w+){3}/([\\w.-]+)", "wrong"],
  ])("in %s…%s, host_regex %s is %s (\\w is ASCII; (?i) takes one-character cases)", (head, tail, regex, verdict) => {
    const dest: RsyslogDestination = {
      kind: "dynafile", hostProperty: "hostname", dynamic: ["hostname"], rules: [], lint: [], notes: [],
      pathParts: [{ text: head }, { property: "hostname", host: true }, { text: tail }],
    };
    expect(hostVerdict(input({ hostRegex: regex }), dest, none).verdict).toBe(verdict);
  });

  it("refuses what PCRE and Python read differently, as the build's check does", () => {
    for (const p of ["a{,2}", "a{,}", "(a)\\1", "[[:digit:]]", "\\K", "a++", "(?|a)", "a(?i)b", "a{1001}", "\\é"]) expect(sharedPcre(p), p).toBe(false);
    for (const p of ["(?i)a{2,3}", "\\_", "(?<h>x)", "(?P<h>x)", "\\d\\.\\Z", "[\\]a]", "a{}"]) expect(sharedPcre(p), p).toBe(true);
  });

  it("puts the build's sample words in the path", () => {
    expect(samplePath([{ text: "/l/" }, { property: "programname" }, { text: "/" }, { property: "$year-utc" }, { text: "/" }, { property: "msg" }])).toBe("/l/app/2026/x");
    expect(hostSamples(inName).map((s) => s.path)).toEqual(["/data/syslog/nm/fw01.log", "/data/syslog/nm/fw01.example.com.log", "/data/syslog/nm/10.1.2.3.log"]);
  });
});
