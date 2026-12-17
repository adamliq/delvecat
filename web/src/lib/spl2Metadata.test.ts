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
    expect(sourcetypeChanges(`| eval sourcetype = if(x == "1", "a:b", vendor)`)).toEqual({ to: ["a:b"], fromEvent: true });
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

describe("metadataChanges: red team", () => {
  it("does not take condition patterns or values for names", () => {
    expect(metadataChanges(`| eval index = if(host LIKE "fw%", "dmz", index)`)).toEqual({ index: { to: ["dmz"], keeps: true } });
    expect(metadataChanges(`| eval index = if(host IN ("fw1", "fw2"), "dmz", index)`)).toEqual({ index: { to: ["dmz"], keeps: true } });
    expect(metadataChanges(`| eval index = if(startswith(host, "fw"), "dmz", index)`)).toEqual({ index: { to: ["dmz"], keeps: true } });
    expect(metadataChanges(`| eval index = if(flag, "a", index)`)).toEqual({ index: { to: ["a"], keeps: true } });
    expect(metadataChanges(`| eval index = if(match(_raw, /\\(x,y/), "a", index)`)).toEqual({ index: { to: ["a"], keeps: true } });
  });

  it("takes a function's string arguments for input, not names", () => {
    expect(metadataChanges(`| eval host = sha256("a")`)).toEqual({ host: { to: [], fromEvent: true } });
    expect(metadataChanges(`| eval index = json_extract(_raw, "idx")`)).toEqual({ index: { to: [], fromEvent: true } });
  });

  it("reads select ... AS and function bodies", () => {
    expect(metadataChanges(`| select *, "dmz" AS index`)).toEqual({ index: { to: ["dmz"] } });
    expect(metadataChanges(`function f($s) { return | from $s | eval index = "fx" }`)).toEqual({ index: { to: ["fx"] } });
  });

  it("keeps no name with control, zero-width or direction-changing characters", () => {
    expect(metadataChanges(`| eval host = "fw\u202e1"`)).toBeUndefined();
    expect(metadataChanges(`| eval host = "fw\u200b1", index = "ok"`)).toEqual({ index: { to: ["ok"] } });
  });

  it("stays fast on long and nested text", () => {
    const N = 50_000;
    const inputs = [
      "| eval index = " + "a".repeat(N),
      "| eval index = if(a" + " ".repeat(N) + "x)",
      "| eval index = a" + "/b".repeat(N / 2),
      '| eval index = "' + "a".repeat(N),
      "| eval index = " + "(".repeat(N / 2) + '"a"' + ")".repeat(N / 2),
      "| eval index = " + "if(x,".repeat(N / 6) + '"a"' + ",index)".repeat(N / 6),
      "| rename a" + " ".repeat(N) + "AS host",
      "| eval index = if(" + "a==b ".repeat(N / 5) + ")",
    ];
    for (const s of inputs) {
      const t = performance.now();
      metadataChanges(s);
      expect(performance.now() - t).toBeLessThan(500);
    }
  });
});
