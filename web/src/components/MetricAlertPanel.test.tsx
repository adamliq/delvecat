import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { pluralTypeLabel, typeGroup, typeLabel } from "../lib/labels";
import { metricAlertsOn, metricAlertSettings, triggerWords } from "../lib/metricAlerts";
import { TYPE_CODES } from "../lib/typeCodes";
import { IndexMetricAlerts, MetricAlertPanel } from "./MetricAlertPanel";

const alert = (name: string, props: Record<string, unknown>, disabled = false) => ({
  id: `s:metricAlert:search/${name}`, instance: "s", type: "metricAlert", name, product: "splunk", app: "search", disabled, properties: props,
});

const catalog = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [
    { id: "s:index:_metrics", instance: "s", type: "index", name: "_metrics", product: "splunk", properties: { datatype: "metric" } },
    { id: "s:adaptiveResponseAction:email", instance: "s", type: "adaptiveResponseAction", name: "email", displayName: "Send email", product: "splunk" },
    alert("CPU busy", {
      metricIndexes: ["_metrics", "k8s_metrics"], filter: "group=pipeline", groupby: ["host", "name"],
      condition: "'avg(cpu)' > 0.9", trigger: { thresholdCount: 3, thresholdPeriod: "5m", suppress: "15m", evaluationPerGroup: true }, actions: ["email", "webhook"],
    }),
    alert("Old one", { metricIndexes: ["_metrics"], condition: "'avg(mem)' > 1", actions: [] }, true),
  ],
  edges: [
    { from: "s:metricAlert:search/CPU busy", to: "s:index:_metrics", type: "reads" },
    { from: "s:metricAlert:search/Old one", to: "s:index:_metrics", type: "reads" },
    { from: "s:metricAlert:search/CPU busy", to: "s:adaptiveResponseAction:email", type: "triggers" },
  ],
} as unknown as CatalogBundle);

const render = (el: ReactElement) => renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);

describe("metric alerts", () => {
  it("is a type with a label, an area and a graph mark", () => {
    expect(typeLabel("metricAlert")).toBe("Metric Alert");
    expect(pluralTypeLabel("metricAlert")).toBe("Metric Alerts");
    expect(typeGroup("metricAlert")).toBe("Searches, alerts and dashboards");
    expect(TYPE_CODES.metricAlert).toBe("MA");
  });

  it("reads the settings and puts the trigger in words", () => {
    const s = metricAlertSettings(catalog.byId.get("s:metricAlert:search/CPU busy")!);
    expect(s.actions).toEqual(["email", "webhook"]);
    expect(triggerWords(s.trigger)).toBe("Fires when the condition is met 3 times in 5m");
    expect(triggerWords({ thresholdCount: 1 })).toBe("Fires each time the condition is met");
    expect(triggerWords({ thresholdCount: 1, thresholdPeriod: "10m" })).toBe("Fires when the condition is met once in 10m");
    expect(triggerWords({})).toBe("Fires each time the condition is met (Splunk's default)");
    expect(triggerWords({ thresholdMode: "always" })).toBe("Fires each time the condition is met");
    expect(triggerWords({ thresholdMode: "once" })).toBe("Fires only the first time the condition is met");
    expect(metricAlertSettings({ id: "x", type: "metricAlert", name: "x", instance: "s", properties: { actions: "oops" } } as never).actions).toEqual([]);
  });

  it("shows an alert's indexes, condition, trigger and actions, linked where the catalog has them", () => {
    const h = render(<MetricAlertPanel catalog={catalog} entity={catalog.byId.get("s:metricAlert:search/CPU busy")!} />);
    const text = h.replace(/<[^>]+>/g, "");
    expect(h).toMatch(/<a [^>]*href="[^"]*index%3A_metrics"[^>]*>_metrics<\/a>/);
    expect(text).toContain("k8s_metrics (not in the catalog)");
    expect(h).toContain("<code>group=pipeline</code>");
    expect(text).toContain("Fires when the condition is met 3 times in 5m, per group; then quiet for 15m");
    expect(h).toMatch(/<a [^>]*href="[^"]*adaptiveResponseAction[^"]*email"[^>]*>Send email<\/a>/);
    expect(text).toContain("webhook (not in the catalog)");
    expect(text).toContain("By name only");
  });

  it("says when an alert has no action", () => {
    const text = render(<MetricAlertPanel catalog={catalog} entity={catalog.byId.get("s:metricAlert:search/Old one")!} />).replace(/<[^>]+>/g, "");
    expect(text).toContain("none: nobody is told when it fires");
  });

  it("shows a wildcard index as written and says how many values were left out", () => {
    const e = { ...alert("Wild", { metricIndexes: ["metrics_*"], unreadIndexes: 2, actions: [] }), product: "splunk" } as never;
    const text = render(<MetricAlertPanel catalog={catalog} entity={e} />).replace(/<[^>]+>/g, "");
    expect(text).toContain("metrics_* (wildcard)");
    expect(text).toContain("2 more values are not an index name and were left out.");
  });

  it("lists the metric alerts on an index, enabled first", () => {
    const ix = catalog.byId.get("s:index:_metrics")!;
    expect(metricAlertsOn(catalog, ix).map((e) => e.name)).toEqual(["CPU busy", "Old one"]);
    const text = render(<IndexMetricAlerts catalog={catalog} entity={ix} />).replace(/<[^>]+>/g, " ");
    expect(text).toContain("Metric alerts on this index");
    expect(text).toContain("CPU busy");
    expect(text).toContain("Disabled");
  });

  it("shows nothing on other objects", () => {
    expect(render(<IndexMetricAlerts catalog={catalog} entity={catalog.byId.get("s:adaptiveResponseAction:email")!} />)).toBe("");
    expect(render(<MetricAlertPanel catalog={catalog} entity={catalog.byId.get("s:index:_metrics")!} />)).toBe("");
  });
});
