import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { REMEDIES } from "./healthView";

// Remove every double-quoted string (with backslash escapes) and report whether the quotes
// balance: what is left is the part of the search Splunk reads as commands.
function outsideQuotes(spl: string): { rest: string; balanced: boolean } {
  let rest = "";
  let inQuote = false;
  for (let i = 0; i < spl.length; i++) {
    const c = spl[i];
    if (inQuote) {
      if (c === "\\") i++;
      else if (c === '"') inQuote = false;
    } else if (c === '"') inQuote = true;
    else rest += c;
  }
  return { rest, balanced: !inQuote };
}

const count = (s: string, ch: string) => s.split(ch).length - 1;

const HOSTILE = [
  'x] | delete [search x',
  "x | outputlookup evil.csv",
  "trailing\\",
  'quote"inside',
  "`evil_macro`",
  '\\" | delete',
];

const entity = (type: string, name: string): Entity =>
  ({ id: `acme:${type}:${name}`, type, name, instance: "acme", app: name, owner: name, displayName: name, properties: {} }) as unknown as Entity;

describe("health remedy searches quote what they interpolate", () => {
  for (const type of ["index", "sourcetype", "savedSearch", "host"]) {
    it(`adds no commands, subsearches or macros for hostile ${type} names`, () => {
      for (const [check, r] of Object.entries(REMEDIES)) {
        if (!r.spl) continue;
        const safe = outsideQuotes(r.spl(entity(type, "safe")));
        for (const name of HOSTILE) {
          const got = outsideQuotes(r.spl(entity(type, name)));
          expect(got.balanced, `${check} ${name}`).toBe(true);
          for (const ch of ["|", "[", "]", "`"]) expect(count(got.rest, ch), `${check} ${name} ${ch}`).toBe(count(safe.rest, ch));
        }
      }
    });
  }

  it("keeps the eventtype wildcard search inside one quoted value", () => {
    const spl = REMEDIES.sourcetypeUnmapped?.spl?.(entity("sourcetype", "a] | delete")) ?? "";
    expect(spl).toContain('search search="*a] | delete*"');
  });
});
