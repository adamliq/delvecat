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

describe("searching Azure Resource Graph inputs", () => {
  const input = {
    id: "i:input:mscs/mscs_azure_resource://Prod", type: "input", name: "mscs_azure_resource://Prod", instance: "i", app: "mscs",
    properties: {
      kind: "mscs_azure_resource",
      microsoft: {
        service: "Azure Resource Graph",
        account: "Tenant1",
        resourceGraphQuery: "resourcechanges | union healthresourcechanges | extend changeType = properties.changeType",
        resourceGraphTables: ["resourcechanges", "healthresourcechanges"],
      },
    },
  } as unknown as Entity;
  const s = new EntitySearch([input]);
  for (const q of ["healthresourcechanges", "changeType", "Azure Resource Graph", "Tenant1"]) {
    it(q, () => expect(s.search(q).map((e) => e.name)).toEqual(["mscs_azure_resource://Prod"]));
  }
});

describe("searching intelligence downloads", () => {
  const input = {
    id: "i:input:SA-ThreatIntelligence/threatlist://acme_blocklist", type: "input", name: "threatlist://acme_blocklist", instance: "i", app: "SA-ThreatIntelligence",
    properties: {
      kind: "threatlist",
      modularInputTitle: "Intelligence Downloads",
      url: "https://taxii.example.com/api2/collections/…/objects/",
      threatlist: { type: "taxii", taxii2Version: "2.1", isThreatIntel: true, siteUser: "svc_taxii", siteUserRealm: "acme_taxii" },
    },
  } as unknown as Entity;
  const s = new EntitySearch([input]);
  for (const q of ["taxii.example.com", "svc_taxii", "acme_taxii", "taxii", "2.1", "Intelligence Downloads"]) {
    it(q, () => expect(s.search(q).map((e) => e.name)).toEqual(["threatlist://acme_blocklist"]));
  }
});
