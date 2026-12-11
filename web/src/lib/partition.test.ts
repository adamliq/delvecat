import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { evaluate, matchPartition, parsePartition, PartitionError } from "./partition";

// The partition forms Ingest Processor writes (from an export of real pipelines, names changed).
const EXAMPLES = [
  'sourcetype == "product:vendor" AND index == "prod_index"',
  'sourcetype == "product:vendor"',
  "match(sourcetype, /product77:(2013|2010|2007):MessageTracking/)",
  "match(sourcetype, /^test:.+:irule$/)",
  "match(sourcetype, /^product:/)",
  'match(index, /.+_index/) AND sourcetype == "product:vendor"',
  'sourcetype == "product:vendor" AND match(index, /.+_index/)',
  'source == "C:\\\\Program Files\\\\folder\\\\log\\\\file.log"',
  "match(source, /.+program\\.snapshots\\.log/)",
  "match(source, /.+program\\.WARNING/)",
  'index == "prod_index" AND sourcetype == "device_log"',
  'index == "prod_index2" AND match(sourcetype, /vendorx/)',
  'index == "prod_index3" AND match(sourcetype, /vendory*/)',
  "match(host, /^device1/) AND match(source, /^\\/var\\/log\\/messages$/) AND match(sourcetype, /^syslog$/)",
  'match(host, /^device[1]5.domain.com/i) AND sourcetype == "stream:http" AND index == "prod_index4"',
  'sourcetype == "stream:http" AND match(host, /device(000[56][0-9]|203[67][0-9]).+/i)',
  'index == "index9"',
  'match(sourcetype, /XmlWinEventLog/i) AND index == "index9"',
  'index == "index88" AND sourcetype == "XmlWinEventLog"',
  "match(sourcetype, /^XmlWinEventLog/i) AND match(index, /(prod_)?index87/)",
  'sourcetype == "XmlWinEventLog" AND match(host, /\\w{4}-db\\d{3}-n\\d{2}/)',
  'match(sourcetype, /^XmlWinEventLog/i) AND index == "prod_index345"',
  "match(sourcetype, /^XmlWinEventLog/i) AND match(index, /(prod_)?index249_/)",
  "match(sourcetype, /vendor-type-(app|auth|connector)/)",
];

function catalog(): Catalog {
  const ent = (type: string, name: string, extra: Record<string, unknown> = {}) => ({ id: `a:${type}:${name}`, type, name, product: "splunk", instance: "a", ...extra });
  const feeds = (from: string, to: string) => ({ from, to, type: "feeds" });
  const b = {
    schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }],
    entities: [
      ent("sourcetype", "product:vendor"), ent("sourcetype", "product:other"), ent("sourcetype", "XmlWinEventLog"),
      ent("sourcetype", "stream:http"), ent("sourcetype", "syslog"), ent("sourcetype", "f5:bigip:irule"),
      ent("index", "prod_index"), ent("index", "dev_index"), ent("index", "index9"), ent("index", "prod_index4"),
      ent("host", "device15.domain.com"), ent("host", "device00057.x"), ent("host", "web01"), ent("host", "device1a"),
      ent("host", "abcd-db123-n01"),
      ent("source", "C:\\Program Files\\folder\\log\\file.log"), ent("source", "/var/log/messages"), ent("source", "/opt/program.snapshots.log"),
    ],
    edges: [
      feeds("a:sourcetype:product:vendor", "a:index:prod_index"), feeds("a:sourcetype:product:vendor", "a:index:dev_index"),
      feeds("a:sourcetype:product:other", "a:index:prod_index"),
      feeds("a:sourcetype:XmlWinEventLog", "a:index:index9"),
      feeds("a:sourcetype:stream:http", "a:index:prod_index4"),
      feeds("a:host:device15.domain.com", "a:sourcetype:stream:http"), feeds("a:host:device00057.x", "a:sourcetype:stream:http"),
      feeds("a:host:web01", "a:sourcetype:stream:http"), feeds("a:host:abcd-db123-n01", "a:sourcetype:XmlWinEventLog"),
      feeds("a:source:/var/log/messages", "a:index:dev_index"),
    ],
  } as unknown as CatalogBundle;
  return new Catalog(b);
}

describe("partition expressions", () => {
  it("parses every form Ingest Processor writes", () => {
    for (const src of EXAMPLES) expect(() => parsePartition(src), src).not.toThrow();
  });

  it("reads strings, regular expressions with escaped slashes and flags", () => {
    const e = parsePartition('source == "C:\\\\Program Files\\\\x.log"');
    expect(e).toMatchObject({ kind: "test", field: "source", op: "==", values: ["C:\\Program Files\\x.log"] });
    const r = parsePartition("match(source, /^\\/var\\/log\\/messages$/)");
    expect(evaluate(r, { source: "/var/log/messages" })).toBe(true);
    expect(evaluate(parsePartition("match(host, /^WEB/i)"), { host: "web01" })).toBe(true);
    expect(evaluate(parsePartition("match(host, /(?i)^WEB/)"), { host: "web01" })).toBe(true);
  });

  it("joins with AND, OR, NOT and parentheses, knowing what it cannot tell", () => {
    const e = parsePartition('(index == "a" OR index == "b") AND NOT sourcetype == "x"');
    expect(evaluate(e, { index: "a", sourcetype: "y" })).toBe(true);
    expect(evaluate(e, { index: "a", sourcetype: "x" })).toBe(false);
    expect(evaluate(e, { index: "c" })).toBe(false);
    expect(evaluate(e, { index: "a" })).toBeUndefined();
    expect(evaluate(parsePartition('host IN ("a", "b") AND like(sourcetype, "f5:%")'), { host: "b", sourcetype: "f5:x" })).toBe(true);
    expect(evaluate(parsePartition('index != "a"'), { index: "b" })).toBe(true);
    // Fields the catalog has no objects for are unknown.
    expect(evaluate(parsePartition('match(_raw, /x/) AND index == "a"'), { index: "a" })).toBeUndefined();
  });

  it("says why an expression is not read", () => {
    expect(() => parsePartition('sourcetype == "x" AND')).toThrow(PartitionError);
    expect(() => parsePartition("match(sourcetype, /x)")).toThrow(/not closed/);
    expect(() => parsePartition("lookup(sourcetype, x)")).toThrow(/unknown function/);
  });
});

describe("matching a partition to the catalog", () => {
  const c = catalog();
  const names = (xs: { name: string }[] | undefined) => (xs ?? []).map((x) => x.name).sort();

  it("matches one field's objects", () => {
    const m = matchPartition(c, parsePartition("match(sourcetype, /^product:/)"), "a");
    expect(names(m.byField.sourcetype)).toEqual(["product:other", "product:vendor"]);
    expect(m.rows.map((r) => r.values.sourcetype).sort()).toEqual(["product:other", "product:vendor"]);
  });

  it("finds the sourcetype and index pairs the catalog knows", () => {
    const m = matchPartition(c, parsePartition('match(index, /.+_index/) AND sourcetype == "product:vendor"'), "a");
    expect(m.rows.filter((r) => r.result).map((r) => `${r.values.sourcetype}@${r.values.index}`).sort()).toEqual([
      "product:vendor@dev_index",
      "product:vendor@prod_index",
    ]);
    // Each field alone too.
    expect(names(m.byField.index)).toEqual(["dev_index", "prod_index", "prod_index4"]);
  });

  it("finds hosts sending a sourcetype into an index", () => {
    const m = matchPartition(c, parsePartition('match(host, /^device[1]5.domain.com/i) AND sourcetype == "stream:http" AND index == "prod_index4"'), "a");
    expect(m.rows.filter((r) => r.result).map((r) => r.values.host)).toEqual(["device15.domain.com"]);
    const m2 = matchPartition(c, parsePartition('sourcetype == "stream:http" AND match(host, /device(000[56][0-9]|203[67][0-9]).+/i)'), "a");
    expect(m2.rows.filter((r) => r.result).map((r) => r.values.host)).toEqual(["device00057.x"]);
    const m3 = matchPartition(c, parsePartition('sourcetype == "XmlWinEventLog" AND match(host, /\\w{4}-db\\d{3}-n\\d{2}/)'), "a");
    expect(m3.rows.filter((r) => r.result).map((r) => r.values.host)).toEqual(["abcd-db123-n01"]);
  });

  it("matches sources, and says when a field is not known for them", () => {
    const m = matchPartition(c, parsePartition('source == "C:\\\\Program Files\\\\folder\\\\log\\\\file.log"'), "a");
    expect(m.rows.map((r) => r.values.source)).toEqual(["C:\\Program Files\\folder\\log\\file.log"]);
    // A source's sourcetype and host are not linked in the catalog: it may match.
    const m2 = matchPartition(c, parsePartition("match(host, /^device1/) AND match(source, /^\\/var\\/log\\/messages$/) AND match(sourcetype, /^syslog$/)"), "a");
    expect(m2.rows.map((r) => [r.values.source, r.result])).toEqual([["/var/log/messages", undefined]]);
    expect(names(m2.byField.host)).toEqual(["device15.domain.com", "device1a"]);
  });

  it("evaluates every example without error", () => {
    for (const src of EXAMPLES) expect(() => matchPartition(c, parsePartition(src), "a"), src).not.toThrow();
  });
});
