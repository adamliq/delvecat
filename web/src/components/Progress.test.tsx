import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { Progress } from "./Progress";

describe("Progress", () => {
  it("shows the share done, or a moving bar when it is not known", () => {
    const known = renderToStaticMarkup(<Progress share={0.426} stage="reading files" label="Opening" />);
    expect(known).toContain('value="42"');
    expect(known).toContain("<strong>42%</strong> · reading files");
    expect(known).toContain('aria-label="Opening: 42% done"');
    const unknown = renderToStaticMarkup(<Progress stage="downloading" label="Opening" />);
    expect(unknown).not.toContain("value=");
    expect(unknown).toContain("Opening: in progress");
    expect(renderToStaticMarkup(<Progress share={7} label="x" />)).toContain('value="100"');
  });
});
