import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("index.html", () => {
  it("has a <base> without href, so hash links find it at once and URLs resolve as before", () => {
    const html = readFileSync(new URL("../index.html", import.meta.url), "utf8").replace(/<!--[\s\S]*?-->/g, "");
    const base = html.match(/<base\b[^>]*>/g) ?? [];
    expect(base).toHaveLength(1);
    expect(base[0]).not.toMatch(/\bhref=/);
    // Before any script or stylesheet: it has to be the first element the search meets.
    expect(html.indexOf("<base")).toBeLessThan(Math.min(...["<script", "<link"].map((t) => html.indexOf(t)).filter((i) => i >= 0)));
  });
});
