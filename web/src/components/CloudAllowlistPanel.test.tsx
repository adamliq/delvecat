import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CloudAllowlistPanel } from "./CloudAllowlistPanel";

describe("CloudAllowlistPanel", () => {
  it("lists the features with port and description, and offers the stack and feature to import for", () => {
    const html = renderToStaticMarkup(
      <CloudAllowlistPanel canImport instances={[{ id: "acme-cloud", name: "Acme Splunk Cloud stack", kind: "splunkCloud" }, { id: "sh", name: "Search head", kind: "splunkEnterprise" }]} />,
    );
    expect(html).toContain("Splunk Cloud IP allowlists");
    expect(html).toContain("Federated search egress");
    expect(html).toContain("<code>s2s</code></td><td>9997</td>");
    expect(html).toContain('<option value="acme-cloud" selected="">Acme Splunk Cloud stack</option>');
    expect(html).not.toContain("Search head</option>");
    expect(html).toContain("Reading the imported allowlists");
  });

  it("offers no import to those who cannot import", () => {
    const html = renderToStaticMarkup(<CloudAllowlistPanel canImport={false} instances={[]} />);
    expect(html).not.toContain("Import files");
  });
});
