import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { objectModel } from "./objectGraph";

const ent = (id: string): Entity => { const [instance, type, name] = id.split(":"); return { id, instance, type, name, product: "splunk", properties: {} } as unknown as Entity; };

describe("how connected an object is", () => {
  it("counts what its neighbours list shows: each object once per direction, sameMachine only where nothing else links them", () => {
    const ids = ["s:index:web", "s:host:a", "s:forwarder:a", "s:savedSearch:x", "s:role:r", "s:host:b", "s:index:other"];
    const c = new Catalog({
      schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
      entities: ids.map(ent),
      edges: [
        { from: "s:host:a", to: "s:index:web", type: "feeds" },
        { from: "s:host:a", to: "s:index:web", type: "writes" }, // a second kind: one link
        { from: "s:savedSearch:x", to: "s:index:web", type: "reads" },
        { from: "s:index:web", to: "s:savedSearch:x", type: "triggers" }, // the other way: its own link
        { from: "s:role:r", to: "s:index:web", type: "grantsAccess" },
        { from: "s:index:web", to: "s:index:web", type: "uses" }, // itself: not counted
        { from: "s:index:web", to: "s:missing:z", type: "uses" }, // not in the catalog
        { from: "s:host:a", to: "s:forwarder:a", type: "sameMachine" },
        { from: "s:forwarder:a", to: "s:host:a", type: "feeds" },
        { from: "s:host:b", to: "s:host:a", type: "sameMachine" },
        { from: "s:index:other", to: "s:index:web", type: "sameMachine" },
      ],
    } as unknown as CatalogBundle);
    const model = objectModel(c);
    for (const id of ids) expect([id, model.weightOf!(c.byId.get(id)!)]).toEqual([id, model.neighbours(c, id).length]);
    expect(model.weightOf!(c.byId.get("s:index:web")!)).toBe(5);
    expect(model.startObject(c)?.id).toBe("s:index:web");
  });

  it("starts at the first of the most connected, as checking every object would", async () => {
    const { demoBundle } = await import("./demoCatalog.testutil");
    const c = new Catalog(demoBundle());
    const model = objectModel(c);
    let want: Entity | undefined;
    for (const type of ["index", "app", "role", "savedSearch"] as const) {
      let best: Entity | undefined, most = -1;
      for (const e of c.ofType(type)) {
        if (e.name.startsWith("_")) continue;
        const w = model.weightOf!(e);
        if (w > most) { best = e; most = w; }
      }
      if (best && most > 0) { want = best; break; }
    }
    expect(want).toBeDefined();
    expect(objectModel(c).startObject(c)?.id).toBe(want!.id);
  });
  it("keeps the first of equally connected objects", () => {
    const c = new Catalog({
      schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
      entities: ["s:index:a", "s:index:b", "s:host:h", "s:role:r"].map(ent),
      edges: [
        { from: "s:host:h", to: "s:index:b", type: "feeds" },
        { from: "s:host:h", to: "s:index:b", type: "writes" }, // two relationships, one link
        { from: "s:role:r", to: "s:index:a", type: "grantsAccess" },
      ],
    } as unknown as CatalogBundle);
    expect(objectModel(c).startObject(c)?.id).toBe("s:index:a");
  });
});
