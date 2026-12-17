import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { contentKey } from "./catalog";
import { fetchSplunkCatalog, splunkdUrl } from "./splunkSource";

describe("splunkdUrl", () => {
  it("keeps the locale and any root endpoint of the page", () => {
    const p = "/servicesNS/nobody/delvecat/x";
    expect(splunkdUrl(p, { pathname: "/en-US/app/delvecat/catalog" })).toBe(`/en-US/splunkd/__raw${p}`);
    expect(splunkdUrl(p, { pathname: "/splunk/de-DE/app/delvecat/catalog" })).toBe(
      `/splunk/de-DE/splunkd/__raw${p}`,
    );
  });
});

const bundle = { schemaVersion: "0.1.0", generatedAt: "2026-01-01T00:00:00Z", instances: [], entities: [], edges: [] };

function store(parts: number, generation = "g1") {
  const packed = gzipSync(Buffer.from(JSON.stringify(bundle)));
  const text = packed.toString("base64");
  const size = Math.ceil(text.length / parts);
  const docs = new Map<string, unknown>();
  for (let n = 0; n < parts; n++) docs.set(`${generation}-${n}`, { data: text.slice(n * size, (n + 1) * size) });
  docs.set("current", {
    generation,
    parts,
    sha256: createHash("sha256").update(packed).digest("hex"),
    bytes: packed.length,
    encoding: "gzip+base64",
  });
  return docs;
}

function fetcher(docs: Map<string, unknown>, status?: number) {
  return async (url: string) => {
    const key = decodeURIComponent(/delvecat_catalog\/([^?]+)/.exec(url)![1]);
    if (status) return new Response("", { status });
    const doc = docs.get(key);
    return doc ? new Response(JSON.stringify(doc)) : new Response("", { status: 404 });
  };
}

describe("fetchSplunkCatalog", () => {
  it("joins the parts, checks the hash and parses the bundle", async () => {
    const r = await fetchSplunkCatalog(fetcher(store(3)));
    expect(r?.bundle.schemaVersion).toBe("0.1.0");
    expect(r?.pointer.parts).toBe(3);
  });

  it("knows the published copy it read (its generation and hash)", async () => {
    const docs = store(2, "g7");
    const r = await fetchSplunkCatalog(fetcher(docs));
    const pointer = docs.get("current") as { sha256: string };
    expect(contentKey(r!.bundle)).toBe(`g7:${pointer.sha256}`);
  });

  it("returns null when nothing is published", async () => {
    expect(await fetchSplunkCatalog(fetcher(new Map()))).toBeNull();
  });

  it("rejects a corrupt catalog", async () => {
    const docs = store(2);
    docs.set("g1-1", { data: "AAAA" });
    await expect(fetchSplunkCatalog(fetcher(docs))).rejects.toThrow(/corrupt/);
  });

  it("explains a permission error", async () => {
    await expect(fetchSplunkCatalog(fetcher(new Map(), 403))).rejects.toThrow(/delvecat_user/);
  });

  it("retries when a newer catalog replaces the parts mid-load", async () => {
    const old = store(2, "g1");
    const fresh = store(1, "g2");
    let calls = 0;
    const r = await fetchSplunkCatalog(async (url) => {
      const key = decodeURIComponent(/delvecat_catalog\/([^?]+)/.exec(url)![1]);
      calls++;
      const docs = calls === 1 ? old : fresh; // the pointer read first is the old one
      const doc = docs.get(key);
      return doc ? new Response(JSON.stringify(doc)) : new Response("", { status: 404 });
    });
    expect(r?.pointer.generation).toBe("g2");
  });
});

import {
  ALL_PARTS, acsStackProblem, DEFAULT_PARTS, DEFAULT_RSYSLOG_PATH, MAX_RSYSLOG_FILES, OPTIONAL_PARTS, PART_GROUPS, RSYSLOG_PATH, buildSearch, formKey, invalidIndexes,
  invalidRsyslogPaths, parseRsyslogPaths, rsyslogPathsProblem, splQuote, withNeeds,
} from "./splunkBuild";

describe("build search", () => {
  it("quotes values so they cannot add arguments or commands", () => {
    expect(splQuote('a "b" \\ c')).toBe('"a \\"b\\" \\\\ c"');
    expect(
      buildSearch({
        parts: ["fields", "indexes"],
        searchTimeout: 120,
        redact: "internal",
        instance: "prod",
        instanceName: 'x" | delete',
        webUrl: "https://sh",
        replaceSmaller: true,
      }),
    ).toBe(
      '| delvecatbuild parts="indexes,inventory,fields" searchtimeout=120 redact=internal instance="prod" ' +
        'instancename="x\\" | delete" weburl="https://sh" replacesmaller=true',
    );
  });

  it("limits field discovery to valid index names, only when fields are discovered", () => {
    const base = { searchTimeout: 0, redact: "none" as const, instance: "", instanceName: "" };
    expect(buildSearch({ ...base, parts: ["fields"], fieldIndexes: " web, app_* ,web" })).toContain(
      'fieldindexes="web,app_*"',
    );
    expect(buildSearch({ ...base, parts: ["indexes"], fieldIndexes: "web" })).not.toContain("fieldindexes");
    expect(invalidIndexes('web, a b, x" | y')).toEqual(["a b", 'x" | y']);
  });

  it("reads rsyslog files only with the rsyslog part, and only those the app may read", () => {
    const base = { searchTimeout: 0, redact: "none" as const, instance: "", instanceName: "" };
    expect(buildSearch({ ...base, parts: ["inputs", "rsyslog"], rsyslogPaths: " /etc/rsyslog.conf, /etc/rsyslog.d/*.conf ,/etc/rsyslog.conf" }))
      .toBe('| delvecatbuild parts="inputs,rsyslog" searchtimeout=0 redact=none rsyslogpaths="/etc/rsyslog.conf,/etc/rsyslog.d/*.conf"');
    // Not ticked: not sent. Empty: the build reads the default file.
    expect(buildSearch({ ...base, parts: ["inputs"], rsyslogPaths: "/etc/rsyslog.conf" })).not.toContain("rsyslogpaths");
    expect(buildSearch({ ...base, parts: ["rsyslog"], rsyslogPaths: " , " })).not.toContain("rsyslogpaths");
    // The ACS stack: only with the IP allow lists part, and only a stack name.
    expect(buildSearch({ ...base, parts: ["acsAllowlists"], acsStack: " Acme " })).toContain("acsstack=acme");
    expect(buildSearch({ ...base, parts: ["acsAllowlists"], acsStack: "sh-i-0abc.acme" })).toContain("acsstack=sh-i-0abc.acme");
    expect(buildSearch({ ...base, parts: ["apps"], acsStack: "acme" })).not.toContain("acsstack");
    expect(buildSearch({ ...base, parts: ["acsAllowlists"], acsStack: 'acme" | delete' })).not.toContain("acsstack");
    expect(acsStackProblem("acme..x")).toMatch(/Not a stack name/);
    expect(acsStackProblem("")).toBe("");
    // A file the app may not read is never sent (the Build page does not start such a build).
    expect(buildSearch({ ...base, parts: ["rsyslog"], rsyslogPaths: '/etc/rsyslog.conf,/etc/shadow" | delete' })).not.toContain("rsyslogpaths");
  });

  it("allows only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf, as the app's command does", () => {
    for (const ok of [DEFAULT_RSYSLOG_PATH, "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf", "/etc/rsyslog.d/50-default.conf", "/etc/rsyslog.d/a_b.c.conf"]) {
      expect(RSYSLOG_PATH.test(ok), ok).toBe(true);
    }
    for (const bad of [
      "/etc/shadow", "/etc/rsyslog.d/../shadow.conf", "/etc/rsyslog.d/sub/x.conf", "/tmp/x.conf", "etc/rsyslog.conf", "/etc/rsyslog.d/x.conf;id",
      "/etc/rsyslog.d/x.conf ", "/etc/rsyslog.d/.conf", "/etc/rsyslog.d/x.cfg", "/etc/rsyslog.conf.d/x.conf", "/etc/rsyslog.d/x y.conf", "/etc/rsyslog.d/x.conf\n",
    ]) {
      expect(RSYSLOG_PATH.test(bad), bad).toBe(false);
    }
    expect(parseRsyslogPaths(" /etc/rsyslog.conf,, /etc/rsyslog.conf ,/etc/rsyslog.d/x.conf ")).toEqual(["/etc/rsyslog.conf", "/etc/rsyslog.d/x.conf"]);
    expect(invalidRsyslogPaths("/etc/rsyslog.conf, /etc/passwd, ../x.conf")).toEqual(["/etc/passwd", "../x.conf"]);
    expect(rsyslogPathsProblem("")).toBe("");
    expect(rsyslogPathsProblem("/etc/rsyslog.d/*.conf")).toBe("");
    expect(rsyslogPathsProblem("/etc/passwd")).toBe("Not files the app may read: /etc/passwd. Only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf (* allowed in the name).");
    const many = Array.from({ length: MAX_RSYSLOG_FILES + 1 }, (_, i) => `/etc/rsyslog.d/f${i}.conf`).join(",");
    expect(rsyslogPathsProblem(many)).toBe("At most 50 files, not 51.");
  });

  it("marks the rsyslog part as reading local files, in the Data group", () => {
    const data = PART_GROUPS.find((g) => g.parts.some((p) => p.id === "rsyslog"))!;
    expect(data.name).toBe("Data");
    expect(data.parts.find((p) => p.id === "rsyslog")?.files).toBe(true);
    expect(PART_GROUPS.flatMap((g) => g.parts).filter((p) => p.files).map((p) => p.id)).toEqual(["rsyslog"]);
  });

  it("lists every part once, adds what parts need, and leaves field discovery and rsyslog out by default", () => {
    expect(new Set(ALL_PARTS).size).toBe(ALL_PARTS.length);
    expect(withNeeds(["fields"])).toEqual(["inventory", "fields"]);
    expect(withNeeds(["hostSourcetypes"])).toEqual(["inventory", "hosts", "hostSourcetypes"]);
    expect(DEFAULT_PARTS).not.toContain("fields");
    expect(DEFAULT_PARTS).not.toContain("rsyslog");
    expect(OPTIONAL_PARTS).toEqual(["fields", "rsyslog", "acsAllowlists"]);
    expect(DEFAULT_PARTS.length).toBe(ALL_PARTS.length - OPTIONAL_PARTS.length);
  });

  it("reads Splunk Web's CSRF cookie", () => {
    expect(formKey("a=1; splunkweb_csrf_token_8000=abc%3D; b=2")).toBe("abc=");
    expect(formKey("a=1")).toBeNull();
  });
});
