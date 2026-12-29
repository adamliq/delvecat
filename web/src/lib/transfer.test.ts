import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { bytesToBase64, emptyIndexText, exportName, gzipBundle, ignoreStack, importCatalog, importedFromOtherHost, isIndexName, jsonPieces, leftOutOf, leftOutWords, listIndexOffers, lookInIndex, newOffers, offerState, scheduledImportHosts, scheduledImportIndex, scheduledImportNew, sendSearch, unignoreStack, type IndexOffer } from "./transfer";
import { sentTo } from "../components/SchedulePanel";
import { buildSearch } from "./splunkBuild";

describe("export and import", () => {
  it("names the file after the instances and the day", () => {
    expect(exportName({ instances: [{ id: "sh1" }, { id: "es:1" }] } as CatalogBundle)).toMatch(/^delvecat-sh1\+es_1-\d{4}-\d{2}-\d{2}\.json\.gz$/);
  });

  it("dates the file with the reader's day, not the UTC one", () => {
    const tz = process.env.TZ;
    process.env.TZ = "America/Los_Angeles";
    try {
      // 8 pm on 27 November in Los Angeles is already the 28th in UTC
      expect(exportName({ instances: [{ id: "sh1" }] } as CatalogBundle, new Date("2026-11-28T04:00:00Z"))).toBe("delvecat-sh1-2026-11-27.json.gz");
    } finally {
      process.env.TZ = tz;
    }
  });

  it("gzips the catalog in its stored form, without its shard list", async () => {
    const blob = await gzipBundle({ schemaVersion: "0.1.0", instances: [{ id: "a" }], entities: [], edges: [], shards: [{ path: "x" }] } as unknown as CatalogBundle);
    const text = await new Response(blob.stream().pipeThrough(new DecompressionStream("gzip"))).text();
    expect(JSON.parse(text)).toEqual({
      schemaVersion: "0.2.0", modelVersion: "0.1.0", instances: [{ id: "a" }], entities: [], edges: [],
      edgeTable: { ids: [], types: [], origins: [], rows: [] },
    });
  });

  it("encodes large files to base64 in chunks", () => {
    const bytes = new Uint8Array(200_000).map((_, i) => i % 256);
    const b64 = bytesToBase64(bytes);
    expect(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))).toEqual(bytes);
  });

  it("posts imports to the app's endpoint and explains failures", async () => {
    let body: unknown;
    const ok = await importCatalog({ source: "stack", url: "https://es:8089", token: "t", verify: true, mode: "combine" }, async (url, init) => {
      expect(url).toContain("/services/delvecat/transfer");
      body = JSON.parse(String(init!.body));
      return new Response(JSON.stringify({ mode: "combine", before: 1, after: 2, importedInstances: ["es"], instances: [], source: "stack es:8089" }));
    });
    expect(ok.after).toBe(2);
    expect(body).toMatchObject({ source: "stack", mode: "combine" });
    await expect(importCatalog({ source: "file", data: "", mode: "replace" }, async () => new Response(JSON.stringify({ error: "Not a catalog" }), { status: 400 }))).rejects.toThrow(/Not a catalog/);
    await expect(importCatalog({ source: "file", data: "", mode: "replace" }, async () => new Response("", { status: 404 }))).rejects.toThrow(/update the app/);
  });
});

describe("JSON in pieces", () => {
  it("joins to exactly JSON.stringify of the object", () => {
    const obj = { a: 1, skip: undefined, list: Array.from({ length: 2503 }, (_, i) => ({ i, s: `x${i}` })), small: [1, 2], o: { n: null } };
    expect(jsonPieces(obj, 1000).join("")).toBe(JSON.stringify(obj));
    expect(jsonPieces({}, 10).join("")).toBe("{}");
    expect(jsonPieces({ only: undefined, b: 2 }, 10).join("")).toBe(JSON.stringify({ only: undefined, b: 2 }));
  });
});

describe("catalogs through an index", () => {
  const offer = (o: Partial<IndexOffer> = {}): IndexOffer => ({
    generation: "x20261120T030000Z-0123456789ab", host: "es-sh", instances: [{ id: "es", name: "ES" }],
    parts: 3, received: 3, complete: true, importable: true, ...o,
  });
  const bundle = (instances: CatalogBundle["instances"]) => ({ instances }) as CatalogBundle;

  it("says how a copy stands against this stack's catalog", () => {
    const sent = offer({ sentAt: "2026-11-20T03:00:00Z" });
    expect(offerState(sent, bundle([{ id: "hub" }] as CatalogBundle["instances"]))).toBe("new");
    expect(offerState(sent, bundle([{ id: "es" }] as CatalogBundle["instances"]))).toBe("own");
    const imported = (generation: string, sentAt: string, host = "es-sh") =>
      bundle([{ id: "es", imported: { from: "index", generation, host, sentAt } }] as CatalogBundle["instances"]);
    expect(offerState(sent, imported(sent.generation, "2026-11-20T03:00:00Z"))).toBe("current");
    expect(offerState(sent, imported("x20261119T030000Z-ffffffffffff", "2026-11-19T03:00:00Z"))).toBe("newer");
    expect(offerState(sent, imported("x20261121T030000Z-ffffffffffff", "2026-11-21T03:00:00Z"))).toBe("older");
    // The copy imported, sent again from another host: not "this copy", and that host is named.
    const elsewhere = imported(sent.generation, "2026-11-20T03:00:00Z", "rogue-hf");
    expect(offerState(sent, elsewhere)).toBe("resent");
    expect(importedFromOtherHost(sent, elsewhere)).toBe("rogue-hf");
    expect(importedFromOtherHost(sent, imported("x20261119T030000Z-ffffffffffff", "2026-11-19T03:00:00Z"))).toBeUndefined();
    // Imported from a file: against when it was imported.
    const fromFile = (at: string) => bundle([{ id: "es", imported: { from: "file es.json.gz", at } }] as CatalogBundle["instances"]);
    expect(offerState(sent, fromFile("2026-11-19T10:00:00+00:00"))).toBe("newer");
    expect(offerState(sent, fromFile("2026-11-21T10:00:00+00:00"))).toBe("older");
    expect(importedFromOtherHost(sent, fromFile("2026-11-19T10:00:00+00:00"))).toBeUndefined();
    expect(offerState(offer({ importable: false, complete: false, received: 1 }), null)).toBe("incomplete");
  });

  it("marks copies from a newer version, and picks what Import all new takes", () => {
    expect(offerState(offer({ readable: false }), null)).toBe("unreadable");
    const hub = offer({ generation: "x20261121T030000Z-aaaaaaaaaaaa", instances: [{ id: "hub", name: "Hub" }], sentAt: "2026-11-21T03:00:00Z" });
    const esNew = offer({ generation: "x20261122T030000Z-bbbbbbbbbbbb", sentAt: "2026-11-22T03:00:00Z" });
    const esOther = offer({ generation: "x20261121T030000Z-cccccccccccc", host: "es-sh2", sentAt: "2026-11-21T03:00:00Z" });
    const later = offer({ generation: "x20261122T030000Z-dddddddddddd", instances: [{ id: "far", name: "Far" }], readable: false });
    const here = bundle([
      { id: "main" },
      { id: "es", imported: { from: "index", generation: "x20261120T030000Z-0123456789ab", host: "es-sh", sentAt: "2026-11-20T03:00:00Z" } },
    ] as CatalogBundle["instances"]);
    // Each stack once (newest first), never this stack's own, nor one this version cannot read.
    expect(newOffers([esNew, esOther, hub, later, offer({ instances: [{ id: "main", name: "M" }] })], here)).toEqual([esNew, hub]);
    // A copy of a stack from another host than it was imported from: only by hand.
    expect(newOffers([esOther], here)).toEqual([]);
  });

  it("says why an index shows no catalog", () => {
    expect(emptyIndexText("x", null)).toMatch(/not there, or your roles cannot search it/);
    expect(emptyIndexText("x", 0)).toMatch(/is empty/);
    expect(emptyIndexText("x", 1200)).toMatch(/holds 1,200 events, but no catalog/);
    expect(emptyIndexText("x", undefined)).toMatch(/No catalog in index x/);
    expect(scheduledImportIndex('| delvecatbuild parts="apps" importindex=hub_exchange send=true')).toBe("hub_exchange");
    expect(scheduledImportIndex('| delvecatbuild importindex="delvecat_exchange"')).toBe("delvecat_exchange");
    expect(scheduledImportIndex("| delvecatbuild parts=apps")).toBeUndefined();
  });

  it("reads which hosts' new stacks the scheduled build imports", () => {
    expect(scheduledImportHosts('| delvecatbuild importindex=x importhosts="es-sh, idx.example.com" send=true')).toEqual(["es-sh", "idx.example.com"]);
    expect(scheduledImportHosts("| delvecatbuild importindex=x importhosts=es-sh")).toEqual(["es-sh"]);
    expect(scheduledImportHosts('| delvecatbuild importhosts="es-sh"')).toEqual([]); // no index: nothing imported
    expect(scheduledImportHosts('| delvecatbuild importindex=x importhosts="ok,bad host"')).toEqual(["ok"]);
    expect(scheduledImportNew("| delvecatbuild importindex=x importnew=true")).toBe(true);
    expect(scheduledImportNew('| delvecatbuild importindex=x importhosts="a"')).toBe(true);
    expect(scheduledImportNew("| delvecatbuild importindex=x importnew=false")).toBe(false);
    expect(scheduledImportNew("| delvecatbuild importnew=true")).toBe(false);
  });

  it("reads how many events an empty index holds", async () => {
    const reply = (body: unknown) => async () => new Response(JSON.stringify(body), { status: 200 });
    expect(await lookInIndex("x", reply({ offers: [], indexEvents: null }))).toEqual({ offers: [], indexEvents: null, declined: [] });
    expect(await lookInIndex("x", reply({ offers: [] }))).toEqual({ offers: [], declined: [] });
    // The stacks kept out of builds that add new ones; anything else in that list is dropped.
    const declined = [{ id: "es", by: "bob", how: "removed" }];
    expect((await lookInIndex("x", reply({ offers: [], declined: [...declined, 3, { by: "x" }] }))).declined).toEqual(declined);
  });

  it("keeps a stack removed or ignored here out of Import all new, and says so", async () => {
    const declined = [{ id: "es", by: "bob", how: "ignored" }];
    expect(offerState(offer(), null, declined)).toBe("declined");
    expect(offerState(offer(), null)).toBe("new");
    expect(newOffers([offer()], null, declined)).toEqual([]);
    // A copy of several stacks is declined only when all of them are.
    expect(offerState(offer({ instances: [{ id: "es", name: "ES" }, { id: "soc", name: "SOC" }] }), null, declined)).toBe("new");
    // Too large to read here: listed, never imported.
    expect(offerState(offer({ tooLarge: true, importable: false }), null)).toBe("tooLarge");
    expect(newOffers([offer({ tooLarge: true, importable: false })], null)).toEqual([]);
    const sent: unknown[] = [];
    const ok = async (_u: string, init?: RequestInit) => { sent.push(JSON.parse(String(init?.body))); return new Response("{}", { status: 200 }); };
    await ignoreStack("es", "es-sh", ok);
    await unignoreStack("es", ok);
    expect(sent).toEqual([{ action: "ignore", instance: "es", host: "es-sh" }, { action: "unignore", instance: "es" }]);
  });

  it("writes the searches that send a catalog, and reads the index back from a schedule", () => {
    expect(sendSearch("delvecat_exchange")).toBe("| delvecatexport | collect index=delvecat_exchange");
    const build = "| delvecatbuild parts=\"apps\" searchtimeout=300 redact=none";
    const scheduled = sendSearch("hub_exchange", build);
    expect(scheduled).toBe(`${build} send=true | collect index=hub_exchange`);
    expect(sentTo(scheduled)).toBe("hub_exchange");
    expect(sentTo(build)).toBeUndefined();
    expect(isIndexName("delvecat_exchange") && !isIndexName('x" OR index=*') && !isIndexName("")).toBe(true);
  });

  it("refreshes imported stacks from an index only with a valid index name", () => {
    const base = { parts: ["apps"], searchTimeout: 300, redact: "none" as const, instance: "", instanceName: "" };
    expect(buildSearch({ ...base, importIndex: "delvecat_exchange" })).toContain(" importindex=delvecat_exchange");
    expect(buildSearch({ ...base, importIndex: "bad name" })).not.toContain("importindex");
  });

  it("lists what other stacks sent, asking the app's endpoint", async () => {
    let sent: unknown;
    const offers = await listIndexOffers("delvecat_exchange", async (_u, init) => {
      sent = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ index: "delvecat_exchange", offers: [offer()] }), { status: 200 });
    });
    expect(sent).toEqual({ source: "index", index: "delvecat_exchange", action: "list" });
    expect(offers.map((o) => o.host)).toEqual(["es-sh"]);
  });

  it("imports the copy chosen, naming the host that sent it", async () => {
    let sent: unknown;
    await importCatalog({ source: "index", index: "delvecat_exchange", generation: offer().generation, host: "es-sh", mode: "combine" }, async (_u, init) => {
      sent = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ host: "es-sh", before: 1, after: 2 }), { status: 200 });
    });
    expect(sent).toEqual({ source: "index", index: "delvecat_exchange", generation: offer().generation, host: "es-sh", mode: "combine" });
  });

  it("says what the server left out of an imported copy, text only", () => {
    const summary = { leftOut: ["left out 1 report line not of its own instances", 7, "", { x: 1 }, "x".repeat(400)] };
    const notes = leftOutOf(summary);
    expect(notes).toHaveLength(2);
    expect(notes[1]).toHaveLength(300);
    expect(leftOutOf({})).toEqual([]);
    expect(leftOutOf(null)).toEqual([]);
    expect(leftOutWords([notes[0]])).toBe(" Left out 1 report line not of its own instances.");
    expect(leftOutWords(["ES search head: left out 1 open reference not of its own instances"])).toBe(" ES search head: left out 1 open reference not of its own instances.");
  });
});
