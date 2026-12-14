import { describe, expect, it } from "vitest";
import { stackServerRoles, syslogServerStacks } from "./syslogServers";

const catalog = (instances: string[]) => ({ ofType: () => instances.map((instance) => ({ instance })) });

describe("syslog servers", () => {
  it("names the stacks that read an rsyslog configuration", () => {
    expect([...syslogServerStacks(catalog(["hf", "hf", ""]))]).toEqual(["hf"]);
  });
  it("adds syslog_server to those stacks' server roles once, for the Browse filter", () => {
    const roles = stackServerRoles([{ id: "hf", roles: ["heavyweight_forwarder"] }, { id: "sh", roles: ["search_head"] }, { id: "bare" }], catalog(["hf", "hf", "bare", "gone"]));
    expect(roles.get("hf")).toEqual(["heavyweight_forwarder", "syslog_server"]);
    expect(roles.get("sh")).toEqual(["search_head"]);
    expect(roles.get("bare")).toEqual(["syslog_server"]);
    expect(roles.has("gone")).toBe(false);
  });
});
