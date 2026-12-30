import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { metricAlertsOn, metricAlertSettings, triggerWords, METRIC_ALERT } from "../lib/metricAlerts";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";

const ALERT_ACTION = "adaptiveResponseAction";

/** A name linked to the object of that type on the stack, plain when the catalog has none. */
function Named({ catalog, instance, type, name }: { catalog: Catalog; instance: string; type: string; name: string }) {
  const o = catalog.findOne(instance, type, name);
  return o ? <Link to={entityPath(o.id)}>{o.displayName ?? o.name}</Link> : <span>{name} <span className="muted small">(not in the catalog)</span></span>;
}

function list(items: string[], render: (x: string) => ReactNode) {
  return items.map((x, i) => <span key={x}>{i > 0 && ", "}{render(x)}</span>);
}

/** On a metric alert: what it watches (metric indexes, filter, group-by), its condition, when
 * it triggers and the actions it runs (by name; their settings are never collected). */
export function MetricAlertPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (entity.type !== METRIC_ALERT) return null;
  const s = metricAlertSettings(entity);
  const t = s.trigger;
  const cut = (k: string) => (s.truncated.includes(k) ? <span className="muted small"> (cut: longer in Splunk)</span> : null);
  return (
    <section className="metric-alert">
      <h2>Metric alert</h2>
      <dl className="facts">
        <dt>Metric indexes</dt>
        <dd>
          {s.metricIndexes.length ? list(s.metricIndexes, (n) => (n.includes("*") ? <span>{n} <span className="muted small">(wildcard)</span></span> : <Named catalog={catalog} instance={entity.instance} type="index" name={n} />)) : <span className="muted">none named</span>}
          {s.unreadIndexes > 0 && <div className="muted small">{s.unreadIndexes.toLocaleString()} more {s.unreadIndexes === 1 ? "value is" : "values are"} not an index name and {s.unreadIndexes === 1 ? "was" : "were"} left out.</div>}
        </dd>
        <dt>Filter</dt>
        <dd>{s.filter ? <><code>{s.filter}</code>{cut("filter")}</> : <span className="muted">every metric in them</span>}</dd>
        <dt>Group by</dt>
        <dd>{s.groupby.length ? list(s.groupby, (g) => <code>{g}</code>) : <span className="muted">not grouped</span>}</dd>
        <dt>Condition</dt>
        <dd>{s.condition ? <><code>{s.condition}</code>{cut("condition")}</> : <span className="muted">not set</span>}</dd>
        <dt>Triggers</dt>
        <dd>
          {triggerWords(t)}
          {t.evaluationPerGroup ? ", per group" : ""}
          {t.suppress ? `; then quiet for ${t.suppress}` : ""}
          {t.actionPerGroup ? " (actions per group)" : ""}
          {t.expires ? `; a triggered alert expires after ${t.expires}` : ""}
          {t.maxTracked !== undefined ? `; tracks at most ${t.maxTracked.toLocaleString()} triggered alerts` : ""}
        </dd>
        <dt>Actions</dt>
        <dd>
          {s.actions.length ? list(s.actions, (a) => <Named catalog={catalog} instance={entity.instance} type={ALERT_ACTION} name={a} />) : <span className="muted">none: nobody is told when it fires</span>}
          <div className="muted small">By name only: the actions&apos; settings (recipients, webhook URLs) are not collected.</div>
        </dd>
      </dl>
    </section>
  );
}

/** On an index: the streaming metric alerts that read it. */
export function IndexMetricAlerts({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (entity.type !== "index") return null;
  const alerts = metricAlertsOn(catalog, entity);
  if (!alerts.length) return null;
  return (
    <section className="index-metric-alerts">
      <h2>Metric alerts on this index</h2>
      <DataTable
        rows={alerts}
        rowKey={(a) => a.id}
        label="Metric alerts on this index"
        csvName={`delvecat-metric-alerts-${entity.name.replace(/[^\w.-]+/g, "_")}.csv`}
        limit={20}
        columns={[
          { label: "Alert", value: (a) => a.displayName ?? a.name, render: (a) => <Link to={entityPath(a.id)}>{a.displayName ?? a.name}</Link> },
          { label: "Status", value: (a) => (a.disabled ? "Disabled" : "Enabled"), render: (a) => (a.disabled ? <span className="muted">Disabled</span> : "Enabled") },
          { label: "Condition", value: (a) => metricAlertSettings(a).condition ?? "", render: (a) => <code className="small">{metricAlertSettings(a).condition ?? ""}</code> },
          { label: "Actions", value: (a) => metricAlertSettings(a).actions.join(", ") || "none" },
          { label: "Health", value: (a) => a.health?.status ?? "ok" },
        ]}
      />
    </section>
  );
}
