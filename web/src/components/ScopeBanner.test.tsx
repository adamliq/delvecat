import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ScopeBanner, stackPickTitle } from "./ScopeBanner";
import { startsAtTop } from "../lib/scrollTop";

const STACKS = [{ id: "acme", name: "Acme production" }, { id: "lab" }];

describe("stack scope shown on every page", () => {
  it("names the stack shown and offers all stacks back", () => {
    const html = renderToString(<ScopeBanner scope="acme" instances={STACKS} onShowAll={() => {}} />).replace(/<!-- -->/g, "");
    expect(html).toContain("Showing only the stack <strong>Acme production</strong>, of 2 in this catalog.");
    expect(html).toContain("Show all stacks");
  });

  it("says nothing with no scope, one stack, or a scope this catalog lacks", () => {
    expect(renderToString(<ScopeBanner scope="" instances={STACKS} onShowAll={() => {}} />)).toBe("");
    expect(renderToString(<ScopeBanner scope="acme" instances={STACKS.slice(0, 1)} onShowAll={() => {}} />)).toBe("");
    expect(renderToString(<ScopeBanner scope="gone" instances={STACKS} onShowAll={() => {}} />)).toBe("");
  });

  it("gives the cut-short stack select the full name", () => {
    expect(stackPickTitle("acme", STACKS)).toBe("Showing only Acme production (2 stacks in this catalog)");
    expect(stackPickTitle("", STACKS)).toBe("2 stacks in this catalog");
  });
});

describe("scroll to the top on going to another page", () => {
  it("does on a link or redirect to another page", () => {
    expect(startsAtTop("/health", "/findings", "PUSH")).toBe(true);
    expect(startsAtTop("/health", "/findings", "REPLACE")).toBe(true);
  });
  it("leaves Back and Forward, the first page and query-only changes alone", () => {
    expect(startsAtTop("/health", "/findings", "POP")).toBe(false);
    expect(startsAtTop(undefined, "/findings", "PUSH")).toBe(false);
    expect(startsAtTop("/findings", "/findings", "REPLACE")).toBe(false);
  });
});

describe("a page's own scroll is not undone by the scroll to the top", () => {
  // Layout resets the scroll in a layout effect, which React runs after the new page's own
  // layout effects: a page that scrolled from useLayoutEffect would be put back at the top.
  it("no page or component scrolls from a layout effect", async () => {
    const { readdirSync, readFileSync, statSync } = await import("node:fs");
    const { join } = await import("node:path");
    const root = join(__dirname, "..");
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.tsx?$/.test(n) && !/\.test\./.test(n) && !p.endsWith("Layout.tsx")) files.push(p);
      }
    };
    walk(root);
    const bad = files.filter((f) => {
      const src = readFileSync(f, "utf8");
      return /useLayoutEffect\(\(\) => \{[^]*?\}, \[/.exec(src)?.[0].match(/scrollIntoView|window\.scroll(To|By)?\(|documentElement\.scrollTop/) != null; // a box of its own may scroll
    });
    expect(bad).toEqual([]);
  });
});
