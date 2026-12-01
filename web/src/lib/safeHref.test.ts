import { describe, expect, it } from "vitest";
import { safeHref } from "./safeHref";

describe("safeHref", () => {
  it("keeps web addresses and drops every other scheme", () => {
    expect(safeHref("https://example.com/a?b=1")).toBe("https://example.com/a?b=1");
    expect(safeHref(" http://x.example ")).toBe("http://x.example");
    for (const bad of ["javascript:alert(1)", "data:text/html,<script>", "file:///etc/passwd", "//evil.example", "", undefined, 3]) expect(safeHref(bad)).toBeUndefined();
  });
});
