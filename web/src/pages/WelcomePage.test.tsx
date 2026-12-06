import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { CatalogCtx } from "../lib/CatalogContext";
import { WelcomePage } from "./WelcomePage";

function render(state: object, problem?: string): string {
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx as never}><MemoryRouter><WelcomePage problem={problem} /></MemoryRouter></CatalogCtx.Provider>,
  );
}

describe("WelcomePage", () => {
  it("with no catalog shows the picture, why, and how to start", () => {
    const html = render({ status: "error", message: "x" }, "No catalog found.");
    expect(html).toContain("Welcome to Delvecat");
    expect(html).toMatch(/<img[^>]+alt="Delvecat:/);
    expect(html).toContain("No catalog loaded");
    expect(html).toContain("No catalog found.");
    expect(html).toContain("Load catalog");
    expect(html).not.toContain("Catalog overview");
  });

  it("with a catalog links into it instead", () => {
    const html = render({ status: "ready", catalog: {}, search: {}, origin: "test" });
    expect(html).toContain("Catalog overview");
    expect(html).not.toContain("No catalog loaded");
  });
});
