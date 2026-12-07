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
  },
} as unknown as Entity;

describe("searching drilldowns", () => {
  const s = new EntitySearch([det]);
  for (const q of ["Device LDAP Search", "Source Device Details", "device_ldap_drilldown", "SplunkAssets.csv", "DNSHostName", "src_user"]) {
    it(q, () => expect(s.search(q).map((e) => e.name)).toEqual(["Rule"]));
  }
});
