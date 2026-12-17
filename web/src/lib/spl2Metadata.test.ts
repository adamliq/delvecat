import { describe, expect, it } from "vitest";
import { metadataChanges } from "./spl2Metadata";

const sourcetypeChanges = (spl2: string | undefined) => metadataChanges(spl2)?.sourcetype;

describe("metadataChanges: sourcetype", () => {
  it("reads a fixed sourcetype", () => {
    expect(sourcetypeChanges(`$pipeline = | from $source | eval sourcetype = "cisco:asa" | into $destination;`)).toEqual({ to: ["cisco:asa"] });
  });

  it("takes only the results of if and case, not what they compare or match", () => {
    const spl2 = `$pipeline = | from $source
      | eval sourcetype = if(match(_raw, /%ASA-\\d/), "cisco:asa", sourcetype)
      | eval sourcetype = case(host == "fw1", "pan:traffic", like(_raw, "%THREAT%"), "pan:threat", true(), sourcetype)
      | into $destination;`;
    expect(sourcetypeChanges(spl2)).toEqual({ to: ["cisco:asa", "pan:traffic", "pan:threat"], keeps: true });
  });

  it("finds it among other assignments and with :=", () => {
    expect(sourcetypeChanges(`| eval a = 1, sourcetype := "x:y", b = "not:this"`)).toEqual({ to: ["x:y"] });
  });

  it("says when the name comes from the event", () => {
    expect(sourcetypeChanges(`| eval sourcetype = "cisco:" + vendor`)).toEqual({ to: [], fromEvent: true });
    expect(sourcetypeChanges(`| eval sourcetype = "cisco:" . vendor`)).toEqual({ to: [], fromEvent: true });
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

describe("metadataChanges: index and host", () => {
  it("reads each field apart", () => {
    const spl2 = `$pipeline = | from $source
      | eval index = if(match(_raw, /secret/), "restricted", index), host = "fw01"
      | eval sourcetype = "pan:traffic"
      | into $destination;`;
    expect(metadataChanges(spl2)).toEqual({
      sourcetype: { to: ["pan:traffic"] },
      index: { to: ["restricted"], keeps: true },
      host: { to: ["fw01"] },
    });
  });

  it("says when an index or host comes from the event", () => {
    expect(metadataChanges(`| eval host = lower(device_name)`)).toEqual({ host: { to: [], fromEvent: true } });
    expect(metadataChanges(`| rename dvc AS host, tenant AS 'index'`)).toEqual({ index: { to: [], fromEvent: true }, host: { to: [], fromEvent: true } });
    expect(metadataChanges(`| eval index = case(host == "a", "netfw", true(), "net_" + region)`)).toEqual({ index: { to: ["netfw"], fromEvent: true } });
  });

  it("ignores filters on them and fields with longer names", () => {
    expect(metadataChanges(`| where index == "main" and host != "x" | eval hostname = "a", index_hint = "b"`)).toBeUndefined();
  });
});
