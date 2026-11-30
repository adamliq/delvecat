import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { authMethodOf, EntitySearch } from "./search";

const e = (id: string, type: string, properties: Record<string, unknown>) =>
  ({ id: `sh:${type}:${id}`, type, name: id, instance: "sh", product: "splunk", properties }) as unknown as Entity;

const entities = [
  e("corp_ldap", "authStrategy", { provider: "LDAP" }),
  e("saml", "authStrategy", { provider: "SAML" }),
  e("saml:okta-admins", "authGroup", { provider: "SAML" }),
  e("ldap:corp_ldap:soc", "authGroup", { provider: "LDAP" }),
  e("jane", "user", { authType: "SAML" }),
  e("admin", "user", { authType: "Splunk" }),
  e("old", "authStrategy", {}), // before the provider was recorded: LDAP
  e("main", "index", {}),
];

describe("authentication method", () => {
  it("is told for strategies, identity groups and users only", () => {
    expect(entities.map(authMethodOf)).toEqual(["LDAP", "SAML", "SAML", "LDAP", "SAML", "Splunk", "LDAP", undefined]);
  });

  it("filters search results", () => {
    const index = new EntitySearch(entities);
    const r = index.query("", { authMethod: ["SAML"] });
    expect(r.results.map((x) => x.id).sort()).toEqual(["sh:authGroup:saml:okta-admins", "sh:authStrategy:saml", "sh:user:jane"]);
    expect(r.facets.authMethod.get("LDAP")).toBe(3);
  });
});
