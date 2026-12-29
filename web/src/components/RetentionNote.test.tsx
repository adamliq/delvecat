import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { RetentionNote } from "./RetentionNote";

describe("RetentionNote", () => {
  it("says something only when the retention needs a look", () => {
    expect(renderToStaticMarkup(<RetentionNote index="x" gaps={[86_400]} frozen={86_400} />)).toContain('class="small notice"');
    expect(renderToStaticMarkup(<RetentionNote index="x" gaps={[86_400]} frozen={7 * 86_400} />)).toBe("");
    expect(renderToStaticMarkup(<RetentionNote index="x" gaps={[]} frozen={null} />)).toBe("");
  });
});
