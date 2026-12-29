import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SetupCard } from "./SetupCard";

describe("SetupCard", () => {
  it("is folded and reads nothing until opened", () => {
    let ran = 0;
    const html = renderToStaticMarkup(<SetupCard index="delvecat_exchange" run={async () => { ran += 1; return []; }} />);
    expect(html).toContain("<h2>Setup</h2>");
    expect(html).toContain("<details>");
    expect(html).toContain("Check what the app needs on this Splunk");
    expect(ran).toBe(0);
  });
});
