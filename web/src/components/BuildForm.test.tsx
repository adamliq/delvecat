import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { Instance } from "../generated/catalog";
import { DEFAULT_PARTS, type BuildOptions } from "../lib/splunkBuild";
import { BuildOptionsForm, BuildProblems, type OptionProblems } from "./BuildForm";

const opts: BuildOptions = { parts: [...DEFAULT_PARTS, "rsyslog"], searchTimeout: 300, redact: "none", instance: "sh1", instanceName: "", importIndex: "delvecat_exchange" };
const fine: OptionProblems = { hostName: false, indexes: [], rsyslogPaths: "", acsStack: "", importIndex: false, importHosts: [] };
const render = (o: Partial<Parameters<typeof BuildOptionsForm>[0]> = {}) => renderToStaticMarkup(
  <MemoryRouter>
    <BuildOptionsForm opts={opts} edit={() => undefined} running={false} bad={fine} indexNames={["web"]} sharedIndex="delvecat_exchange"
      importNew={false} partial={false} others={[]} redacted={false} {...o} />
  </MemoryRouter>,
);

describe("the Build page's options form (split out of BuildPage)", () => {
  it("shows the options the selected parts take, and no errors when all is well", () => {
    const html = render();
    expect(html).toContain('id="build-options"');
    expect(html).toContain("rsyslog files to read");
    expect(html).not.toContain("Discover fields only in indexes"); // fields not selected
    expect(html).toContain("Also import new stacks sent to");
    expect(html).not.toContain('class="error');
  });

  it("names each problem the page found", () => {
    const html = render({ bad: { ...fine, hostName: true, rsyslogPaths: "Only /etc/rsyslog.d/", importHosts: ["bad host"] }, importNew: true });
    expect(html).toContain("Letters, digits, dots, - and _ only.");
    expect(html).toContain("Only /etc/rsyslog.d/");
    expect(html).toContain("Not host names: bad host");
  });

  it("says what a build does with stacks imported from others, redacted or not", () => {
    const others = [{ id: "es", name: "ES search head", kind: "splunkEnterprise" } as Instance];
    expect(render({ others })).toContain("replaces only this Splunk&#x27;s part and keeps them");
    expect(render({ others, redacted: true })).toContain("A redacted catalog keeps no stacks imported from others");
    expect(render({ partial: true })).toContain("Only the selected parts are read");
  });
});

describe("the parts a build could not read in full", () => {
  it("tells failed and partly read parts apart", () => {
    const html = renderToStaticMarkup(<BuildProblems failed={[
      { connector: "splunk.apps", status: "failed", message: "403" },
      { connector: "splunk.indexes", status: "partial", message: "some hidden" },
    ]} />);
    expect(html).toContain("1 part failed, 1 only partly read");
    expect(html).toContain("is-failed");
    expect(html).toContain("is-partial");
    expect(html).toContain("403");
  });
});
