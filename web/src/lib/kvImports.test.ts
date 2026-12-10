import { describe, expect, it } from "vitest";
import { listKind, PAGE_ROWS, removeKind } from "./kvImports";

type Call = { url: URL; method: string };

/** A KV collection of `n` documents of one kind, answering pages as Splunk does. */
function collection(n: number, status = 200) {
  const calls: Call[] = [];
  const docs = Array.from({ length: n }, (_, i) => ({ _key: `k${String(i).padStart(6, "0")}`, kind: "thing" }));
  const fetchFn = async (url: string, init?: RequestInit) => {
    const u = new URL(url, "http://splunk.test");
    calls.push({ url: u, method: init?.method ?? "GET" });
    if (status !== 200) return new Response("{}", { status });
    const skip = Number(u.searchParams.get("skip") ?? 0);
    const limit = Number(u.searchParams.get("limit") ?? 50000);
    return new Response(JSON.stringify(docs.slice(skip, skip + limit)));
  };
  return { calls, fetchFn };
}

describe("imported documents kept in the KV store", () => {
  it("reads every one a page at a time, sorted by key, and stops at a short page", async () => {
    const c = collection(PAGE_ROWS * 2 + 7);
    const rows = await listKind<{ _key: string }>("thing", "things", c.fetchFn);
    expect(rows).toHaveLength(PAGE_ROWS * 2 + 7);
    expect(new Set(rows.map((r) => r._key)).size).toBe(rows.length);
    expect(c.calls.map((x) => x.url.searchParams.get("skip"))).toEqual(["0", String(PAGE_ROWS), String(PAGE_ROWS * 2)]);
    for (const x of c.calls) {
      expect(x.url.searchParams.get("sort")).toBe("_key");
      expect(JSON.parse(x.url.searchParams.get("query")!)).toEqual({ kind: "thing" });
    }
  });

  it("asks once more when the last page is exactly full", async () => {
    const c = collection(PAGE_ROWS);
    expect(await listKind("thing", "things", c.fetchFn)).toHaveLength(PAGE_ROWS);
    expect(c.calls).toHaveLength(2);
  });

  it("has none without access or a collection, and says what could not be read otherwise", async () => {
    expect(await listKind("thing", "things", collection(3, 403).fetchFn)).toEqual([]);
    expect(await listKind("thing", "things", collection(3, 404).fetchFn)).toEqual([]);
    await expect(listKind("thing", "things", collection(3, 500).fetchFn)).rejects.toThrow(/imported things \(HTTP 500\)/);
  });

  it("removes them all in one request that names their kind, never the whole collection", async () => {
    const c = collection(10);
    await removeKind("thing", "no", c.fetchFn);
    expect(c.calls).toHaveLength(1);
    expect(c.calls[0].method).toBe("DELETE");
    expect(c.calls[0].url.pathname).toMatch(/\/storage\/collections\/data\/delvecat_catalog$/);
    expect(JSON.parse(c.calls[0].url.searchParams.get("query")!)).toEqual({ kind: "thing" });
    await expect(removeKind("", "no", c.fetchFn)).rejects.toThrow(/No kind/);
    expect(c.calls).toHaveLength(1);
    await expect(removeKind("thing", "Only publishers", collection(0, 403).fetchFn)).rejects.toThrow("Only publishers");
  });
});
