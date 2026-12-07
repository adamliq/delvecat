import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { EntitySearch } from "./search";

const det = {
  id: "i:correlationSearch:es/Rule", type: "correlationSearch", name: "Rule", instance: "i", app: "es",
  properties: {
    createsNotable: true,
    search: "index=main | stats count by src",
    drilldowns: [
      { name: "Device LDAP Search", search: "| savedsearch device_ldap_drilldown host=$host$" },
      { name: "Source Device Details", search: "| inputlookup SplunkAssets.csv | search DNSHostName=\"$src$*\"" },
    ],
    artifactFields: { identity: ["src_user"] },
    nextSteps: "1. [[action|ping]]: Ping the host\n2. Escalate to the network team with the runbook",
  },
} as unknown as Entity;

describe("searching drilldowns", () => {
  const s = new EntitySearch([det]);
  for (const q of ["Device LDAP Search", "Source Device Details", "device_ldap_drilldown", "SplunkAssets.csv", "DNSHostName", "src_user", "runbook", "escalate network"]) {
    it(q, () => expect(s.search(q).map((e) => e.name)).toEqual(["Rule"]));
  }
});
