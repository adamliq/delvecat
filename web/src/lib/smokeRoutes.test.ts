import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { commandsOf } from "./commands";
import { demoBundle } from "./demoCatalog.testutil";

// The browser smoke test opens every address in scripts/routes.cjs: it must list every route.
const { ROUTES } = createRequire(import.meta.url)("../../scripts/routes.cjs") as { ROUTES: Record<string, string> };
const app = readFileSync(new URL("../App.tsx", import.meta.url), "utf8");
const routed = [...app.matchAll(/<Route\s+path="([^"]+)"/g)].map((m) => m[1]);
const smoke = readFileSync(new URL("../../scripts/smoke.cjs", import.meta.url), "utf8");
const perf = readFileSync(new URL("../../scripts/perf.cjs", import.meta.url), "utf8");

describe("the smoke test's routes", () => {
  it("are every route in App.tsx, no more and no fewer", () => {
    expect(routed.length).toBeGreaterThan(30);
    expect(Object.keys(ROUTES).sort()).toEqual([...new Set(routed)].sort());
  });

  it("open an address of their own route (a sample name for a parameterised one)", () => {
    for (const [route, address] of Object.entries(ROUTES)) {
      const path = address.split("?")[0];
      if (route === "*") { expect(routed).not.toContain(path); continue; }
      const pattern = new RegExp(`^${route.replace(/\*$/, ".+").replace(/:[a-z]+/gi, "[^/]+")}$`);
      expect(path, route).toMatch(pattern);
    }
  });

  it("name objects the demo catalog has", () => {
    const b = demoBundle();
    const param = (route: string) => decodeURIComponent(ROUTES[route].split("/").pop()!.split("?")[0]);
    expect(b.entities.some((e) => e.id === param("/entity/*"))).toBe(true);
    expect((b.glossary ?? []).some((g) => g.term === param("/glossary/:term"))).toBe(true);
    expect((b.domains ?? []).some((d) => d.name === param("/domains/:name"))).toBe(true);
    expect((b.dataProducts ?? []).some((d) => d.name === param("/products/:name"))).toBe(true);
    expect(b.entities.some((e) => commandsOf(e).includes(param("/commands/:name")))).toBe(true);
  });

  it("are what smoke.cjs opens, and perf.cjs times the heavy pages", () => {
    expect(smoke).toMatch(/require\("\.\/routes\.cjs"\)/);
    for (const heavy of ["/servers", "/scheduler", "/acceleration", "/dependencies", "/microsoft-coverage", "/rest-exposure", "/test-library", "/build-parts"]) {
      expect(perf, heavy).toContain(`nav("${heavy}"`);
    }
  });
});
