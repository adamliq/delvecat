import { describe, expect, it } from "vitest";
import { partReports, resultText, stepResult, stepWords, type Step } from "./BuildPartsLibrary";
import { ALL_PARTS } from "../lib/splunkBuild";
import manifest from "../generated/buildParts.json";

describe("partReports", () => {
  const reports = [
    { connector: "splunk.apps" }, { connector: "splunk.appsExtra" }, { connector: "dbConnect.jobMetrics" },
    { connector: "dbConnect.connections" }, { connector: "lineage" },
  ];
  it("matches a Splunk part exactly and a product part by its steps", () => {
    expect(partReports(reports, "apps").map((r) => r.connector)).toEqual(["splunk.apps"]);
    expect(partReports(reports, "dbConnect")).toHaveLength(2);
    expect(partReports(reports, "lineage")).toEqual([]);
  });
  it("every Build page part has a unique id, and its steps from the ingestion", () => {
    expect(new Set(ALL_PARTS).size).toBe(ALL_PARTS.length);
    const parts = (manifest as { parts: Record<string, { steps: unknown[] }> }).parts;
    expect(Object.keys(parts).sort()).toEqual([...ALL_PARTS].sort());
    for (const id of ALL_PARTS) expect(parts[id].steps.length, id).toBeGreaterThan(0);
  });
});

describe("stepResult", () => {
  const search: Step = { kind: "search", name: "dbx_job_metrics", spl: "index=_internal" };
  const rest: Step = { kind: "rest", name: "/services/{owner}/{app}/configs/conf-db_connections" };
  const own = [
    { connector: "dbConnect.connections", status: "ok" },
    { connector: "dbConnect.jobMetrics", status: "skipped", message: "not available: search dbx_job_metrics" },
  ];
  const part = { status: "partial", objects: 7, note: "not available: search dbx_job_metrics" };
  it("finds the report that names the step", () => {
    expect(stepWords(rest)).toBe("configs/conf-db_connections");
    expect(stepResult(search, own, part).status).toBe("skipped");
    expect(stepResult(rest, own, part).status).toBe("ok");
  });
  it("is not in this build when its part is not", () => {
    expect(stepResult(rest, [], { status: "", objects: 0, note: "" }).status).toBe("");
  });
});

describe("resultText", () => {
  it("says in words what the In this catalog cell shows, for the CSV", () => {
    expect(resultText({ status: "ok", objects: 1, note: "" })).toBe("Read: 1 object");
    expect(resultText({ status: "partial", objects: 0, note: "403 on configs" })).toBe("Partly read (403 on configs)");
    expect(resultText({ status: "", objects: 0, note: "" })).toBe("Not in this build");
  });
});
