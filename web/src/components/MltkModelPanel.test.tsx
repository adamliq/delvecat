import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { CHECK_RULES } from "../lib/checkRules";
import { CHECK_TITLES } from "../lib/findings";
import { REMEDIES, sectionOf } from "../lib/healthView";
import { typeGroup, typeLabel } from "../lib/labels";
import { areaOfType } from "../lib/marks";
import { modelUse, modelsOf } from "../lib/mltkModels";
import { TYPE_CODES } from "../lib/typeCodes";
import { MltkModelPanel, SearchModels } from "./MltkModelPanel";

const demo = new Catalog(demoBundle());

function render(entity: Entity, Panel: typeof MltkModelPanel, catalog: Catalog = demo) {
  const html = renderToStaticMarkup(<MemoryRouter><Panel catalog={catalog} entity={entity} /></MemoryRouter>);
  return html.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
}

const model = (name: string) => {
  const e = demo.entities.find((x) => x.type === "mltkModel" && x.instance === "acme" && x.name === name);
  expect(e, name).toBeDefined();
  return e!;
};

describe("MLTK models in the demo", () => {
  it("shows who trains and who applies a model, and its algorithm", () => {
    const m = model("login_anomaly_model");
    const use = modelUse(demo, m);
    expect(use.trainedBy.map((e) => e.name)).toEqual(["ML - Train login anomaly model"]);
    // The saved search and the dashboard panel that apply it (both in the demo fixture).
    expect(use.appliedBy.map((e) => [e.type, e.name])).toEqual([
      ["savedSearch", "ML - Login anomalies"],
      ["dashboard", "ml_login_anomalies"],
    ]);
    const text = render(m, MltkModelPanel);
    expect(text).toContain("DensityFunction");
    expect(text).toContain("Trained by");
    expect(text).toContain("ML - Train login anomaly model (disabled)");
    expect(text).toContain("Applied by");
    expect(text).toContain("ML - Login anomalies");
    expect(m.health?.checks.map((c) => c.check)).toContain("mltkModelStale");
  });

  it("a model only a search trains, with its summary search; one nothing applies", () => {
    const rt = model("web_rt_model");
    expect(rt.properties).toMatchObject({ source: "trainingSearch", algorithm: "LinearRegression" });
    const text = render(rt, MltkModelPanel);
    expect(text).toContain("A search that trains it (no model file yet)");
    expect(text).toContain("Summary shown by");
    expect(render(model("churn_2025"), MltkModelPanel)).toContain("no search applies it");
    expect(model("churn_2025").usage?.unused).toBe(true);
  });

  it("a search's page lists the models it trains and applies; a missing one is a finding", () => {
    const trainer = demo.entities.find((e) => e.instance === "acme" && e.name === "ML - Train web response time model")!;
    expect(modelsOf(demo, trainer).trains.map((e) => e.name)).toEqual(["web_rt_model"]);
    expect(render(trainer, SearchModels)).toContain("Trainsweb_rt_model");
    const broken = demo.entities.find((e) => e.instance === "acme" && e.name === "ML - License usage forecast")!;
    expect(broken.health?.checks.find((c) => c.check === "mltkModelMissing")?.message).toContain("license_forecast_model");
    expect(render(model("churn_2025"), SearchModels)).toBe("");
  });

  it("is a type with a label, a code, a group, an area and checks described", () => {
    expect(typeLabel("mltkModel")).toBe("MLTK Model");
    expect(TYPE_CODES.mltkModel).toBe("ML");
    expect(typeGroup("mltkModel")).toBe("Knowledge objects");
    expect(areaOfType("mltkModel")).toBe("knowledge");
    for (const id of ["mltkModelMissing", "mltkModelStale"]) {
      expect(CHECK_TITLES[id], id).toBeTruthy();
      expect(CHECK_RULES[id], id).toBeDefined();
      expect(REMEDIES[id], id).toBeDefined();
      expect(sectionOf(id)).toBe("mltk");
    }
  });

  it("nothing for other objects, and no names for a model nothing links", () => {
    const lone: Entity = { id: "x:mltkModel:search/m", type: "mltkModel", name: "m", instance: "x", product: "splunk" } as Entity;
    const c = new Catalog({ entities: [lone], edges: [], instances: [] } as unknown as CatalogBundle);
    const text = render(lone, MltkModelPanel, c);
    expect(text).toContain("not known");
    expect(text).toContain("no search trains it");
    const other = demo.entities.find((e) => e.type === "index")!;
    expect(render(other, MltkModelPanel)).toBe("");
  });
});

describe("MltkModelPanel kind", () => {
  it("names an ONNX model as uploaded", () => {
    const bundle = demoBundle();
    const catalog = new Catalog(bundle);
    const entity = { id: "s:mltkModel:a/m", type: "mltkModel", name: "m", properties: { modelType: "onnx", algorithm: "ONNX" } } as unknown as Entity;
    const html = renderToStaticMarkup(<MemoryRouter><MltkModelPanel catalog={catalog} entity={entity} /></MemoryRouter>);
    expect(html).toContain("ONNX (uploaded)");
    expect(html).toContain("uploaded, not trained by a search");
  });
});
