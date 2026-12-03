import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { CopyButton, copyText } from "./CopyButton";
import { countText, FilterBar } from "./FilterBar";
import { HealthTrend } from "./HealthParts";
import { clampIndex } from "./NavParts";

describe("copyText (every Copy button)", () => {
  it("copies to the clipboard", async () => {
    let got = "";
    expect(await copyText("abc", "Copy", { clipboard: { writeText: async (t) => { got = t; } } })).toBe("copied");
    expect(got).toBe("abc");
  });
  it("offers a prompt without a clipboard, and says when neither works", async () => {
    const refused = { writeText: async () => { throw new Error("denied"); } };
    let prompted = "";
    expect(await copyText("abc", "Copy this", { clipboard: refused, prompt: (_m, v) => { prompted = v; } })).toBe("prompted");
    expect(prompted).toBe("abc");
    expect(await copyText("abc", "Copy this", { clipboard: refused, prompt: () => { throw new Error("no prompt"); } })).toBe("failed");
    expect(await copyText("abc", "Copy this", {})).toBe("failed");
  });
  it("the button has a status region there before anything is copied", () => {
    const html = renderToStaticMarkup(<CopyButton text="x" label="Copy SPL" />);
    expect(html).toContain('role="status"');
    expect(html).toContain("Copy SPL");
  });
});

describe("FilterBar", () => {
  it('says "x of y" in one way', () => {
    expect(countText({ shown: 3, total: 3, noun: "finding", nouns: "findings" })).toBe("3 findings");
    expect(countText({ shown: 1, total: 1, noun: "finding", nouns: "findings" })).toBe("1 finding");
    expect(countText({ shown: 2, total: 1200, noun: "object" })).toBe(`2 of ${(1200).toLocaleString()} object`);
  });
  it("keeps its live region in the page even with nothing to say", () => {
    const html = renderToStaticMarkup(<FilterBar fields={[]} />);
    expect(html).toContain('aria-live="polite"');
  });
});

describe("HealthTrend", () => {
  it("lists its points in a table for reading without a mouse, and the tooltip is no status", () => {
    const html = renderToStaticMarkup(<HealthTrend history={[
      { at: "2026-11-01T00:00:00Z", critical: 3, warning: 5 },
      { at: "2026-11-02T00:00:00Z", critical: 1, warning: 4, findings: 9 },
    ] as never} />);
    expect(html).toContain('<div class="visually-hidden"><table>');
    expect(html.match(/<tr>/g)?.length).toBe(3);
    expect(html).not.toContain('role="status"');
  });
});

describe("the Go to palette", () => {
  it("keeps the chosen row within the rows when they get fewer", () => {
    expect(clampIndex(7, 3)).toBe(2);
    expect(clampIndex(1, 3)).toBe(1);
    expect(clampIndex(4, 0)).toBe(0);
    expect(clampIndex(-1, 5)).toBe(0);
  });
});
