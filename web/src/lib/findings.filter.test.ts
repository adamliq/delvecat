import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { filterFindings, type Finding } from "./findings";

const ent = (name: string, extra: Partial<Entity> = {}) => ({ id: `s:savedSearch:${name}`, type: "savedSearch", name, instance: "s", ...extra }) as Entity;
const f = (entity: Entity, message: string, check = "allTime"): Finding => ({ entity, check, status: "warning", message }) as Finding;

describe("filterFindings text", () => {
  const all = [
    f(ent("Token Expiry", { app: "Auth", owner: "Alice" }), "Searches all time"),
    f(ent("web_errors", { displayName: "Web Errors" }), "Runs every MINUTE"),
    f(ent("other", { annotations: { owners: ["Platform Team"] } } as Partial<Entity>), "fine"),
  ];
  const names = (text: string) => filterFindings(all, { text }).map((x) => x.entity.name);
  it("matches names, display names, messages, apps and owners, ignoring case", () => {
    expect(names("TOKEN")).toEqual(["Token Expiry"]);
    expect(names("web errors")).toEqual(["web_errors"]);
    expect(names("minute")).toEqual(["web_errors"]);
    expect(names("auth")).toEqual(["Token Expiry"]);
    expect(names("alice")).toEqual(["Token Expiry"]);
    expect(names("platform")).toEqual(["other"]);
    expect(names("  ")).toHaveLength(3);
    expect(names("nothing like it")).toEqual([]);
  });
});
