/** The demo catalog shows every kind of object, relationship and usage measure the build can
 * collect (web/src/generated/buildParts.json), so every page has something to show. */
import { describe, expect, it } from "vitest";
import manifest from "../generated/buildParts.json";
import { demoBundle } from "./demoCatalog.testutil";

type Part = { objects: string[]; links: string[]; measures: string[] };
const parts = (manifest as { parts: Record<string, Part> }).parts;

describe("demo catalog coverage", () => {
  const b = demoBundle();
  const typeOf = new Map(b.entities.map((e) => [e.id, e.type]));
  const types = new Set<string>(typeOf.values());
  const links = new Set(b.edges.map((e) => `${typeOf.get(e.from)} ${e.type} ${typeOf.get(e.to)}`));
  const measures = new Map<string, Set<string>>();
  for (const e of b.entities) {
    const u = (e as { usage?: Record<string, unknown> }).usage ?? {};
    for (const k of Object.keys(u)) {
      if (!measures.has(e.type)) measures.set(e.type, new Set());
      measures.get(e.type)!.add(k);
    }
  }

  it("has every kind of object a build part makes", () => {
    const missing = Object.entries(parts).flatMap(([p, v]) => v.objects.filter((o) => !types.has(o)).map((o) => `${p}: ${o}`));
    expect(missing).toEqual([]);
  });

  it("has every relationship a build part makes", () => {
    const missing = Object.entries(parts).flatMap(([p, v]) => v.links.filter((l) => !links.has(l)).map((l) => `${p}: ${l}`));
    expect(missing).toEqual([]);
  });

  it("has a Splunk input reading every file rsyslog writes", () => {
    const fed = new Set(b.edges.filter((e) => e.type === "feeds" && typeOf.get(e.to) === "input").map((e) => e.from));
    const unread = b.entities.filter((e) => e.type === "rsyslogDestination" && (e.properties as { kind?: string } | undefined)?.kind !== "forward" && !fed.has(e.id)).map((e) => e.name);
    expect(unread).toEqual([]);
  });

  it("has every usage measure a build part records", () => {
    const missing = Object.entries(parts).flatMap(([p, v]) => v.measures.filter((m) => {
      const [, key, of] = /^(\w+) \(of (.*)\)$/.exec(m) ?? [];
      return !of.split(" or ").some((t) => measures.get(t)?.has(key));
    }).map((m) => `${p}: ${m}`));
    expect(missing).toEqual([]);
  });
});
