import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { fieldsOfTerm, glossaryRows, termFields, termsOfField } from "./glossaryFields";

const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
  ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra });
const fld = (st: string, n: string, terms?: string[]) =>
  ent("field", `${st}/${n}`, { properties: { sourcetype: st, field: n }, ...(terms ? { annotations: { glossaryTerms: terms } } : {}) });

// In catalog order: b's user (annotated with a synonym, twice in different case), a's src, a's user.
const bUser = fld("b", "user", ["Account", "ACCOUNT"]);
const aSrc = fld("a", "src");
const aUser = fld("a", "user");
const other = fld("a", "other", ["Something else"]);
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities: [bUser, aSrc, ent("index", "main"), aUser, other],
  edges: [],
  glossary: [
    { term: "User", synonyms: ["account"], fields: ["user"] },
    { term: "Source", fields: ["src", "src"] },
    { term: "Person", fields: ["user"] },
  ],
};

describe("glossary terms and fields, from one index", () => {
  const c = new Catalog(bundle);

  it("finds a term's fields by name and by annotation (a synonym, any case), each once, in catalog order", () => {
    expect(fieldsOfTerm(c, bundle.glossary![0]).map((f) => f.name)).toEqual(["b/user", "a/user"]);
    expect(fieldsOfTerm(c, bundle.glossary![1]).map((f) => f.name)).toEqual(["a/src"]);
    expect(fieldsOfTerm(c, { term: "Something ELSE" }).map((f) => f.name)).toEqual(["a/other"]);
    expect(fieldsOfTerm(c, { term: "Nothing" })).toEqual([]);
  });

  it("names a field's terms: annotated, and the terms listing its name", () => {
    expect(termsOfField(c, bUser)).toEqual(["Account", "ACCOUNT", "User", "Person"]);
    expect(termsOfField(c, aSrc)).toEqual(["Source"]);
    expect(termsOfField(c, other)).toEqual(["Something else"]);
  });

  it("works a term's fields out once, shared by the Glossary and the term's page", () => {
    const tf = termFields(c, bundle.glossary![0]);
    expect(tf.fields.map((f) => f.name)).toEqual(["a/user", "b/user"]);
    expect([...tf.sourcetypes]).toEqual(["a", "b"]);
    expect(termFields(c, bundle.glossary![0])).toBe(tf);
    expect(glossaryRows(c)[0].tf).toBe(tf);
  });
});
