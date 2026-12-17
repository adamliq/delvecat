import { describe, expect, it } from "vitest";
import { sourcetypeChanges } from "./spl2Sourcetype";

describe("sourcetypeChanges", () => {
  it("reads a fixed sourcetype", () => {
    expect(sourcetypeChanges(`$pipeline = | from $source | eval sourcetype = "cisco:asa" | into $destination;`)).toEqual({ to: ["cisco:asa"] });
  });

  it("takes only the results of if and case, not what they compare or match", () => {
    const spl2 = `$pipeline = | from $source
      | eval sourcetype = if(match(_raw, /%ASA-\\d/), "cisco:asa", sourcetype)
      | eval sourcetype = case(host == "fw1", "pan:traffic", like(_raw, "%THREAT%"), "pan:threat", true(), sourcetype)
      | into $destination;`;
    expect(sourcetypeChanges(spl2)).toEqual({ to: ["cisco:asa", "pan:traffic", "pan:threat"] });
  });

  it("finds it among other assignments and with :=", () => {
    expect(sourcetypeChanges(`| eval a = 1, sourcetype := "x:y", b = "not:this"`)).toEqual({ to: ["x:y"] });
  });

  it("says when the name comes from the event", () => {
    expect(sourcetypeChanges(`| eval sourcetype = "cisco:" + vendor`)).toEqual({ to: [], fromEvent: true });
    expect(sourcetypeChanges(`| eval sourcetype = lower(vendor_type)`)).toEqual({ to: [], fromEvent: true });
    expect(sourcetypeChanges(`| rename vendor_type AS sourcetype`)).toEqual({ to: [], fromEvent: true });
    expect(sourcetypeChanges(`| eval sourcetype = if(x == "1", "a:b", 'vendor')`)).toEqual({ to: ["a:b"], fromEvent: true });
  });

  it("follows branches", () => {
    const spl2 = `$pipeline = | from $source | branch [| eval sourcetype = "a:one" | into $d1], [| eval sourcetype = "a:two" | into $d2];`;
    expect(sourcetypeChanges(spl2)).toEqual({ to: ["a:one", "a:two"] });
  });

  it("ignores filters, comments and other commands", () => {
    expect(sourcetypeChanges(`| where sourcetype == "cisco:asa" | eval x = sourcetype`)).toBeUndefined();
    expect(sourcetypeChanges(`// eval sourcetype = "old"\n/* | eval sourcetype = "older" */ | eval y = 1`)).toBeUndefined();
    expect(sourcetypeChanges(`| eval note = "a | eval sourcetype = \\"x\\""`)).toBeUndefined();
    expect(sourcetypeChanges(undefined)).toBeUndefined();
    expect(sourcetypeChanges("| eval sourcetype == 1")).toBeUndefined();
  });
});
