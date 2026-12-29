import { describe, expect, it } from "vitest";
import { cutAtWord, cutStartAtWord } from "./cutText";

// Words as axe's label-content-name-mismatch splits them: letters and digits.
const words = (s: string) => s.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
const inName = (shown: string, name: string) => {
  const w = words(shown), n = words(name);
  return n.some((_, i) => w.every((x, j) => n[i + j] === x));
};

describe("cutting a name between words", () => {
  it("keeps whole words, so what is shown is part of the name", () => {
    expect(cutAtWord("splunk_web_service (acme-stg)", 24)).toBe("splunk_web_service…");
    expect(cutAtWord("Web - Orders vs Errors by Region and Week", 20)).toBe("Web - Orders vs…");
    expect(inName(cutAtWord("acme_web_analyst_long_role_name", 16), "Role: acme_web_analyst_long_role_name on stg")).toBe(true);
  });
  it("leaves a short name alone and cuts a single long word where the room ends", () => {
    expect(cutAtWord("short", 20)).toBe("short");
    expect(cutAtWord("x".repeat(40), 10)).toBe(`${"x".repeat(9)}…`);
  });
  it("keeps the end from a whole word", () => {
    const s = cutStartAtWord("aaaa_bbbbbbbb_cccc.log", 12);
    expect(s).toBe("…cccc.log");
    expect(inName(s, "Source aaaa_bbbbbbbb_cccc.log")).toBe(true);
  });
});
