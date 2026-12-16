import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { DataModelTab, DatasetCrumbs, DatasetTab } from "./DataModelTab";
import { DataModelSummary } from "./DataModelSummary";
import { MiddleText } from "./MiddleText";
import { RAW_SHOWN, RawJson } from "./RawJson";

// A model ten levels deep: Root > L1 > ... > L9, each with fields of its own.
const names = ["Root", ...Array.from({ length: 9 }, (_, i) => `L${i + 1}`)];
const datasets = names.map((name, i) => ({
  name,
  parent: i ? names[i - 1] : "BaseEvent",
  path: names.slice(0, i + 1).join("."),
  fields: ["_time", ...names.slice(0, i + 1).map((n) => `${n.toLowerCase()}_f`)],
  fieldInfo: [{ name: `${name.toLowerCase()}_f`, type: "string" }],
  constraint: i ? `level=${i}` : "index=deep",
}));
const model: Entity = {
  id: "i:dataModel:app/Deep", type: "dataModel", name: "Deep", product: "splunk", instance: "i", app: "app",
  properties: { datasets },
};
const objects: Entity[] = datasets.map((d) => ({
  id: `i:dataModelDataset:app/Deep.${d.path}`, type: "dataModelDataset", name: `Deep.${d.path}`, product: "splunk", instance: "i", app: "app",
  properties: { dataModel: "Deep", datasetName: d.name, path: d.path, fields: d.fields },
}));
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-12-16T00:00:00Z", instances: [{ id: "i", name: "I", kind: "splunkEnterprise" }],
  entities: [model, ...objects],
  edges: [
    ...objects.map((o) => ({ from: model.id, to: o.id, type: "contains" })),
    ...objects.slice(1).map((o, i) => ({ from: o.id, to: objects[i].id, type: "inherits" })),
  ],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);
const html = (node: React.ReactElement) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);

describe("the Datasets tab", () => {
  const out = html(<DataModelTab catalog={catalog} entity={model} />);
  it("lists each dataset as a row of its own, indented by level up to 8 (not nested: indents added up)", () => {
    const depths = [...out.matchAll(/class="dataset-node" style="--depth:(\d+)"/g)].map((m) => Number(m[1]));
    expect(depths).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 8]);
    expect(out).not.toMatch(/class="dataset-node"[^>]*>(?:(?!<\/details>).)*class="dataset-node"/s);
  });
  it("has a filter, folding of what is below a dataset, and builds no panel until one is opened", () => {
    expect(out).toContain('aria-label="Filter datasets by dataset or field name"');
    expect(out).toContain("Hide the 9 datasets below Root");
    expect(out).toContain("Top level only");
    expect(out).not.toContain("<table"); // all closed
    expect(out).toContain("level 10 · 11 fields (1 its own)");
  });
});

describe("a dataset's page", () => {
  it("shows its fields, its own first, and links its parent and data model", () => {
    const deep = objects[9];
    const out = html(<DatasetTab catalog={catalog} entity={deep} />);
    expect(out).toContain("Include 10 inherited fields (from 10 datasets above it)");
    expect(out).toMatch(/<a href="\/entity\/i%3AdataModel%3Aapp%2FDeep"[^>]*>Deep<\/a>/);
    expect(out).toContain(">L8</a>"); // inherits from
    expect(out).toContain("l9_f");
    expect(out).not.toContain(">root_f<"); // inherited, left out until asked
  });
  it("says where it is, the middle levels behind “…” when there are many", () => {
    const out = html(<DatasetCrumbs catalog={catalog} entity={objects[9]} />);
    expect(out).toContain(">Root</a>");
    expect(out).toContain("… 6 more");
    expect(out).toContain(">L7</a>");
    expect(out).toContain(">L8</a>");
    expect(out).not.toContain(">L3</a>");
  });
});

describe("a data model's Overview", () => {
  it("sums its datasets up instead of listing them", () => {
    const out = html(<DataModelSummary entity={model} onOpen={() => {}} />);
    expect(out).toContain("10 (1 at the top level, up to 10 levels deep)");
    expect(out).toContain("See each dataset on the Datasets tab");
  });
});

describe("the Raw tab", () => {
  it("shows a long object's first part, with the rest on asking or as a file", () => {
    const big: Entity = { ...model, properties: { text: "x".repeat(RAW_SHOWN + 10) } };
    const out = html(<RawJson entity={big} />);
    expect(out).toContain("Show all");
    expect(out).toContain("Download JSON");
    expect(out.length).toBeLessThan(RAW_SHOWN + 2000);
    expect(html(<RawJson entity={model} />)).not.toContain("Show all");
  });
});

describe("the rest of the layout fixes", () => {
  it("groups the searches naming a dataset by kind, with each kind's full count", () => {
    const searchers: Entity[] = Array.from({ length: 12 }, (_, i) => ({
      id: `i:${i < 8 ? "savedSearch" : "correlationSearch"}:app/s${i}`, type: i < 8 ? "savedSearch" : "correlationSearch",
      name: `s${i}`, product: "splunk", instance: "i", app: "app", properties: {},
      lineage: { dataModelDatasets: ["Deep.Root"] },
    }) as Entity);
    const withSearches = new Catalog({
      ...bundle,
      entities: [...bundle.entities, ...searchers],
    } as unknown as CatalogBundle);
    const out = html(<DatasetTab catalog={withSearches} entity={objects[0]} />);
    expect(out).toMatch(/Saved search[^<]* \(8\):/i);
    expect(out).toContain("Detection (4):");
    expect(out).toContain("Show all 12");
    expect(out).toContain("all on its Relationships tab");
  });
  it("says on the Overview whether the model is accelerated", () => {
    const on = { ...model, properties: { ...model.properties, accelerated: true, accelerationEarliest: "-7d" } };
    expect(html(<DataModelSummary entity={on} onOpen={() => {}} />)).toContain("Yes, summaries from -7d");
    expect(html(<DataModelSummary entity={model} onOpen={() => {}} />)).toMatch(/Accelerated<\/dt><dd>No/);
  });
  it("cuts a long id in the middle, keeping it whole to copy and on asking", () => {
    const id = `i:dataModelDataset:app/${"Long_Name.".repeat(20)}End`;
    const out = html(<MiddleText text={id} />);
    expect(out).toContain(`title="${id}"`);
    expect(out).toContain(id.slice(-40));
    expect(out).toContain("Show whole");
    expect(html(<MiddleText text="i:index:app/main" />)).toBe("<code>i:index:app/main</code>");
  });
});
