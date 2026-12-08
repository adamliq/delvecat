import { describe, expect, it } from "vitest";
import { WordIndex } from "./wordIndex";

const FIELDS = ["name", "description"] as const;
const make = (docs: [string, string][], boost = { name: 4 }) => {
  const w = new WordIndex(FIELDS, boost);
  for (const d of docs) w.add(d);
  return w;
};
const docs = (w: WordIndex, q: string) => w.search(q).map((h) => h.doc);

describe("WordIndex", () => {
  const w = make([
    ["web_proxy", "Proxy logs from the web tier"],
    ["firewall", "Blocked connections"],
    ["webserver access", "Apache access logs"],
    ["auth", "Authentication events"],
    ["other", "nothing about the web"],
  ]);

  it("matches whole words, starts of words and near misses", () => {
    expect(docs(w, "web")).toEqual([0, 2, 4]);
    expect(docs(w, "apach")).toEqual([2]);
    expect(docs(w, "firewal")).toEqual([1]);
    expect(docs(w, "authentikation")).toEqual([3]);
    // Four letters or fewer: no near misses.
    expect(docs(w, "aut")).toEqual([3]);
    expect(docs(w, "atuh")).toEqual([]);
  });

  it("needs every word", () => {
    expect(docs(w, "web logs")).toEqual([0, 2]);
    expect(docs(w, "web blocked")).toEqual([]);
    expect(docs(w, "")).toEqual([]);
  });

  it("ranks names above descriptions, even a longer word in a name", () => {
    expect(docs(w, "web")[0]).toBe(0);
    const [first, , last] = w.search("web");
    expect(first.match).toEqual({ terms: ["web"], fields: ["name", "description"] });
    expect(w.search("web")[1].match).toEqual({ terms: ["webserver"], fields: ["name"] });
    expect(last.match).toEqual({ terms: ["web"], fields: ["description"] });
  });

  it("is case-insensitive and splits at Splunk separators", () => {
    expect(docs(w, "WEB-proxy")).toEqual([0]);
    expect(docs(w, "web_proxy")).toEqual([0]);
  });

  it("shares a match between objects that matched the same way", () => {
    const many = make(Array.from({ length: 50 }, (_, i) => [`alpha ${i}`, ""] as [string, string]));
    const hits = many.search("alpha");
    expect(hits).toHaveLength(50);
    expect(hits.map((h) => h.doc)).toEqual([...Array(50).keys()]); // ties in the order added
    expect(new Set(hits.map((h) => h.match)).size).toBe(1);
  });

  it("gives the same answers sealed in steps", () => {
    const words = Array.from({ length: 30000 }, (_, i) => [`n${(i * 7919) % 30000} shared`, `d${i % 97}`] as [string, string]);
    const a = make(words), b = make(words);
    a.seal();
    let steps = 0;
    for (const _ of b.sealSteps()) steps++;
    expect(steps).toBeGreaterThan(2);
    expect(b.sealed).toBe(true);
    for (const q of ["n1", "n12345", "d5 shared", "share"]) expect(b.search(q)).toEqual(a.search(q));
  });

  it("refuses objects after sealing", () => {
    const s = make([["a", "b"]]);
    s.seal();
    expect(() => s.add(["c", "d"])).toThrow();
  });
});
