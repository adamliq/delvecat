import { describe, expect, it } from "vitest";
import { matchThemeCommands } from "./theme";

describe("matchThemeCommands", () => {
  const choices = (t: string) => matchThemeCommands(t).map((c) => c.choice);
  it("finds a command from the words of its own label", () => {
    expect(choices("theme light")).toEqual(["light"]);
    expect(choices("theme dark")).toEqual(["dark"]);
    expect(choices("theme: light")).toEqual(["light"]);
  });
  it("still matches a single word or prefix", () => {
    expect(choices("theme")).toEqual(["light", "dark", "auto"]);
    expect(choices("dar")).toEqual(["dark"]);
  });
  it("offers nothing for unrelated words", () => {
    expect(choices("theme jquery")).toEqual([]);
    expect(choices("")).toEqual([]);
  });
});
