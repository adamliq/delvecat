import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// Page-only rules live in a stylesheet beside the page (or panel) that needs them and load
// with its code; styles.css keeps what the first screen and every page share.
const dir = (sub: string) => new URL(`../${sub}/`, import.meta.url);
const sheets = ["pages", "components"].flatMap((sub) =>
  readdirSync(dir(sub)).filter((f) => f.endsWith(".css")).map((f) => ({ sub, css: f, tsx: f.replace(/\.css$/, ".tsx") })));

describe("page stylesheets", () => {
  it("are each imported by their own page or panel, which is loaded on demand", () => {
    expect(sheets.length).toBeGreaterThan(10);
    const app = readFileSync(new URL("../App.tsx", import.meta.url), "utf8");
    const entry = ["../App.tsx", "../main.tsx", "./EntityPage.tsx", "./Home.tsx", "./SearchPage.tsx", "./WelcomePage.tsx", "./NotFoundPage.tsx", "../components/Layout.tsx"]
      .map((p) => readFileSync(new URL(p, import.meta.url), "utf8")).join("\n");
    for (const s of sheets) {
      const code = readFileSync(new URL(s.tsx, dir(s.sub)), "utf8");
      expect(code, s.tsx).toContain(`import "./${s.css}";`);
      const name = s.tsx.replace(/\.tsx$/, "");
      // Not imported by the first screen: a page App.tsx loads lazily, or a module none of
      // the first screen's files imports by name.
      const lazyPage = new RegExp(`import\\("\\./pages/${name}"\\)`).test(app);
      const firstScreen = new RegExp(`^import [^;]*from "[./]*(components|pages)/${name}";`, "m").test(entry);
      expect(lazyPage || !firstScreen, s.tsx).toBe(true);
    }
  });

  it("hold only rules scoped by a class (none for bare elements every page has)", () => {
    for (const s of sheets) {
      const css = readFileSync(new URL(s.css, dir(s.sub)), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
      const selectors = [...css.matchAll(/(@?[^{}@;]+)\{/g)].map((m) => m[1].trim()).filter((x) => !x.startsWith("@") && !/^(from|to|\d+%)$/.test(x));
      for (const sel of selectors.flatMap((x) => x.split(","))) expect(sel.trim(), `${s.css}: ${sel}`).toMatch(/\.[_a-zA-Z]/);
    }
  });

  it("keep the cascade: a page rule never silently beats a shared rule on the same element", () => {
    // A page sheet loads after styles.css, so of two one-class rules setting the same property
    // on one element, the page's now wins whatever their order was. Such a pair needs a rule
    // naming both classes (.a.b) that says which value it gets, or both rules in one sheet.
    const strip = (css: string) => css.replace(/\/\*[\s\S]*?\*\//g, "");
    const oneClass = (css: string) => {
      const out = new Map<string, Set<string>>();
      for (const m of strip(css).matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        const props = [...m[2].matchAll(/([\w-]+)\s*:/g)].map((p) => p[1]);
        for (const sel of m[1].split(",").map((x) => x.trim())) {
          if (!/^\.[\w-]+$/.test(sel)) continue;
          const had = out.get(sel.slice(1)) ?? new Set<string>();
          props.forEach((p) => had.add(p));
          out.set(sel.slice(1), had);
        }
      }
      return out;
    };
    const sharedCss = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
    const shared = oneClass(sharedCss);
    const pageCss = sheets.map((x) => readFileSync(new URL(x.css, dir(x.sub)), "utf8"));
    const allCss = strip([sharedCss, ...pageCss].join("\n"));
    const page = new Map<string, Set<string>>();
    for (const css of pageCss) for (const [k, v] of oneClass(css)) page.set(k, v);
    const both = (a: string, b: string) => new RegExp(`\\.${a}\\.${b}(?![\\w-])|\\.${b}\\.${a}(?![\\w-])`).test(allCss);
    const code = (sub: string) => readdirSync(dir(sub)).filter((f) => f.endsWith(".tsx") && !f.includes(".test."))
      .map((f) => readFileSync(new URL(f, dir(sub)), "utf8"));
    // Pairs checked against styles.css as it was before the split: the page rule came after the
    // shared one there too, so it winning now changes nothing.
    const pageWins = new Set([
      "changes-by-type mini-table", "seg-light seg-differs", "seg-light seg-swatch", "dep-kinds plain-list",
      "dep-members plain-list", "ms-block-chips chips", "server-compare-table mini-table", "servers-intro lede",
      "access-denied access-cell", "bloom-sel fb-field", "size-found bloom-matches", "schedule-send sort",
      "net-key-field net-key", "net-inconsistent-key net-key",
    ]);
    const bad: string[] = [];
    // Each className attribute's value: a string, or an expression in balanced braces.
    const attrs = (src: string) => {
      const out: string[] = [];
      for (const m of src.matchAll(/className=/g)) {
        let i = m.index! + 10;
        if (src[i] === '"') { out.push(src.slice(i + 1, src.indexOf('"', i + 1))); continue; }
        if (src[i] !== "{") continue;
        let depth = 0, j = i;
        for (; j < src.length; j++) {
          if (src[j] === "{") depth++;
          else if (src[j] === "}" && --depth === 0) break;
        }
        // Only the text inside its string and template literals.
        out.push([...src.slice(i, j).matchAll(/"([^"]*)"|`([^`]*)`/g)].map((x) => x[1] ?? x[2]).join(" "));
      }
      return out;
    };
    for (const src of [...code("pages"), ...code("components")]) {
      for (const value of attrs(src)) {
        // The class names written. "flag flag-${t}" (a base class and its modifier) stands
        // for every modifier class it can make.
        const words = [...value.matchAll(/[a-z][\w-]*(?:\$\{)?/g)].map((m) => m[0]);
        const whole = new Set(words.filter((w) => !w.endsWith("${")));
        const classes = (w: string) => {
          if (!w.endsWith("${")) return [w];
          const base = w.slice(0, -2);
          if (!base.endsWith("-") || !whole.has(base.slice(0, -1))) return [];
          return [...shared.keys(), ...page.keys()].filter((c) => c.startsWith(base) && !c.slice(base.length).includes("-"));
        };
        const on = new Set(words.flatMap(classes));
        for (const a of on) {
          const pa = page.get(a);
          if (!pa || shared.has(a)) continue;
          for (const b of on) {
            const sb = shared.get(b);
            if (b === a || !sb || page.has(b) || both(a, b) || pageWins.has(`${a} ${b}`)) continue;
            const clash = [...pa].filter((p) => sb.has(p));
            if (clash.length) bad.push(`.${a} (page) and .${b} (styles.css): ${clash.join(", ")}`);
          }
        }
      }
    }
    expect([...new Set(bad)]).toEqual([]);
  });

  it("left the shared stylesheet the rules the first screen needs", () => {
    const shared = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
    for (const cls of [".tiles", ".entity-row", ".topbar", ".skip-link"]) expect(shared, cls).toContain(cls);
    expect(shared.length).toBeLessThan(160_000);
  });
});
