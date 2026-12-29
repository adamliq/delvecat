import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { hostOf, webUrlOf } from "./HealthParts";

const bundle = (webUrl: string) => ({ instances: [{ id: "i", name: "i", kind: "splunkEnterprise", webUrl }] }) as unknown as CatalogBundle;
const e = { id: "i:index:a", type: "index", name: "a", instance: "i" } as Entity;

describe("search links to an instance's Splunk Web", () => {
  it("use only an http or https address (an imported catalog's webUrl is another stack's word)", () => {
    expect(webUrlOf(bundle("https://sh2.example.com:8000"), e)).toBe("https://sh2.example.com:8000");
    expect(webUrlOf(bundle("javascript:alert(1)"), e)).toBeUndefined();
    expect(webUrlOf(bundle("https://a b"), e)).toBeUndefined();
    expect(webUrlOf({ instances: [] } as unknown as CatalogBundle, e)).toBeUndefined();
  });
  it("name the host the search is sent to", () => {
    expect(hostOf("https://sh2.example.com:8000/en-US")).toBe("sh2.example.com:8000");
    expect(hostOf("not a url")).toBe("not a url");
  });
});
