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

  it("shows each group's count from the last build's ACS counts, with warnings", () => {
    const html = renderToStaticMarkup(
      <CloudAllowlistPanel canImport={false} instances={[{ id: "acme-cloud", name: "Acme", kind: "splunkCloud", properties: { ipAllowlistSubnetCounts: { hec: 150, s2s: 40, "search-api": 2 } } }]} />,
    );
    expect(html).toContain("Allow list groups");
    expect(html).toContain("190<span class=\"muted\"> (counted by the last build)</span>");
    expect(html).toContain("⚠ Indexer: 190 of 230 subnets, near the limit (40 left for hec, s2s together)");
    expect(html).toContain("⚠ Single Instance (if the stack is a single instance): 192 of 230");
  });

  it("says which allow lists the last build could not read from ACS, and how the build part reads them", () => {
    const html = renderToStaticMarkup(
      <CloudAllowlistPanel canImport={false} instances={[{ id: "acme-cloud", name: "Acme", kind: "splunkCloud", properties: { ipAllowlistStatus: { hec: "ok", s2s: "forbidden", "idm-ui": "not found" } } }]} />,
    );
    expect(html).toContain("⚠ s2s: forbidden when the last build read it from ACS");
    expect(html).toContain("⚠ idm-ui: not found when the last build read it from ACS");
    expect(html).not.toContain("hec: ok");
    expect(html).toContain("<code>edit_tokens_own</code>");
    expect(html).toContain("valid for 5 minutes");
  });
});
