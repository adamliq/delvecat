import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DataTable } from "./DataTable";

describe("DataTable csvOnly", () => {
  it("leaves a csvOnly column out of the table", () => {
    const html = renderToStaticMarkup(
      <DataTable rows={[{ a: "x-value", b: "y-value" }]} rowKey={(r) => r.a}
        columns={[{ label: "Hidden", csvOnly: true, value: (r) => r.a }, { label: "Shown", value: (r) => r.b }]} />,
    );
    expect(html).not.toContain("Hidden");
    expect(html).not.toContain("x-value");
    expect(html).toContain("Shown");
    expect(html).toContain("y-value");
  });
});
