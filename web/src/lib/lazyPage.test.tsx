import { Suspense } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { page } from "./lazyPage";

describe("page (lazily loaded)", () => {
  const shown = (P: ReturnType<typeof page>) => renderToString(<Suspense fallback={<p>Loading</p>}><P /></Suspense>);

  it("shows the page at once once its code is loaded, without the Loading fallback", async () => {
    const load = vi.fn(async () => ({ Thing: () => <h1>Thing</h1> }));
    const P = page(load, "Thing");
    expect(shown(P)).toContain("Loading");
    await P.preload();
    expect(shown(P)).toContain("<h1>Thing</h1>");
    expect(shown(P)).not.toContain("Loading");
    expect(load).toHaveBeenCalledTimes(1); // preload and render share one download
  });

  it("downloads only once however often it is preloaded", async () => {
    const load = vi.fn(async () => ({ Other: () => <p>x</p> }));
    const P = page(load, "Other");
    await Promise.all([P.preload(), P.preload()]);
    expect(load).toHaveBeenCalledTimes(1);
  });
});
