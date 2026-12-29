import { Suspense } from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { PageError } from "../components/ErrorBoundary";
import { isChunkLoadError, page } from "./lazyPage";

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

describe("page whose code failed to download", () => {
  it("tries the download again the next time, instead of keeping the failure", async () => {
    let fail = true;
    const load = vi.fn(async () => {
      if (fail) throw new TypeError("Failed to fetch dynamically imported module: /assets/Thing.js");
      return { Thing: () => <h1>Thing</h1> };
    });
    const P = page(load, "Thing");
    await expect(P.preload()).rejects.toThrow("dynamically imported");
    fail = false;
    await P.preload();
    expect(load).toHaveBeenCalledTimes(2);
    expect(shown(P)).toContain("<h1>Thing</h1>");
  });

  it("is told apart from other errors and explained in plain words", () => {
    expect(isChunkLoadError(new TypeError("Failed to fetch dynamically imported module: x.js"))).toBe(true);
    expect(isChunkLoadError(new TypeError("Importing a module script failed."))).toBe(true);
    expect(isChunkLoadError(new Error("error loading dynamically imported module"))).toBe(true);
    expect(isChunkLoadError(new Error("x is undefined"))).toBe(false);
    const html = renderToString(<PageError error={new TypeError("Failed to fetch dynamically imported module: x.js")} />);
    expect(html).toContain("could not be downloaded");
    expect(html).not.toContain("<code>");
    expect(renderToString(<PageError error={new Error("boom")} />)).toContain("<code>boom</code>");
  });
});

const shown = (P: ReturnType<typeof page>) => renderToString(<Suspense fallback={<p>Loading</p>}><P /></Suspense>);
