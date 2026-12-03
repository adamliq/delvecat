import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { deploymentNeighbours } from "./tiers";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "deploymentServer", properties } as unknown as Entity;
};

describe("downstream deployment servers from deployment clients", () => {
  it("finds every server whose client a server is, once per bundle, ignoring itself and other types", () => {
    const bundle = {
      instances: [
        { id: "ds1", name: "DS One", kind: "splunkEnterprise" },
        { id: "ds2", name: "DS Two", kind: "splunkEnterprise" },
        { id: "ds3", name: "DS Three", kind: "splunkEnterprise" },
      ],
      entities: [
        ent("ds1:deploymentClient:ds3", { deploymentServerInstance: "ds3" }),
        ent("ds1:deploymentClient:ds2", { deploymentServerInstance: "ds2" }),
        ent("ds1:deploymentClient:ds2b", { deploymentServerInstance: "ds2" }),
        ent("ds1:deploymentClient:self", { deploymentServerInstance: "ds1" }),
        ent("ds1:serverClass:x", { deploymentServerInstance: "ds3" }),
        ent("ds2:deploymentClient:ds3", { deploymentServerInstance: "ds3" }),
      ],
    } as unknown as CatalogBundle;
    expect(deploymentNeighbours(bundle, "ds1").downstream).toEqual([{ id: "ds2", name: "DS Two" }, { id: "ds3", name: "DS Three" }]);
    expect(deploymentNeighbours(bundle, "ds2").downstream).toEqual([{ id: "ds3", name: "DS Three" }]);
    expect(deploymentNeighbours(bundle, "ds3").downstream).toEqual([]);
    // A bundle with other objects (one stack's part) has its own answer.
    expect(deploymentNeighbours({ ...bundle, entities: [] }, "ds1").downstream).toEqual([]);
  });
});
