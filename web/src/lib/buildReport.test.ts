import { describe, expect, it } from "vitest";
import { buildSummary } from "./buildReport";

const base = { generatedAt: "2026-12-17T10:00:00Z", entities: new Array(3) } as never as Parameters<typeof buildSummary>[0];

describe("buildSummary", () => {
  it("uses the whole build's time, counts parts and objects", () => {
    const s = buildSummary({
      ...base,
      build: { durationSecs: 42 },
      ingestionReport: [
        { connector: "splunk.apps", status: "ok", counts: { entities: 2 }, durationSecs: 1 },
        { connector: "splunk.users", status: "skipped", message: "permission denied" },
      ],
    });
    expect(s).toMatchObject({ outcome: "succeeded", seconds: 42, partsTime: false, parts: 2, objects: 3, builds: 1 });
    expect(s.counts).toEqual({ ok: 1, partial: 0, skipped: 1, failed: 0 });
  });

  it("adds up the parts' times when the build recorded none, and reports failures", () => {
    const s = buildSummary({
      ...base,
      ingestionReport: [
        { connector: "splunk.apps", status: "ok", durationSecs: 1.5 },
        { connector: "splunk.indexes", status: "partial", durationSecs: 2 },
        { connector: "splunk.savedSearches", status: "failed", message: "SearchTimeout" },
      ],
    });
    expect(s).toMatchObject({ outcome: "partsFailed", seconds: 3.5, partsTime: true });
  });

  it("says partly read, and keeps the merged build count", () => {
    const s = buildSummary({ ...base, build: { durationSecs: 9, builds: 4 }, ingestionReport: [{ connector: "splunk.indexes", status: "partial" }] });
    expect(s).toMatchObject({ outcome: "partial", builds: 4, seconds: 9 });
  });

  it("has no time when nothing was timed", () => {
    expect(buildSummary({ ...base, ingestionReport: [{ connector: "splunk.apps", status: "ok" }] }).seconds).toBeUndefined();
  });
});
