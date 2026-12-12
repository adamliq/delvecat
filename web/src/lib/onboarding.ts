import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { cimCoverage, schemaFields } from "./schema";

export type StepState = "done" | "todo" | "unknown";

export interface OnboardingStep {
  key: string;
  label: string;
  state: StepState;
  detail: string;
}

/** The props.conf settings a well onboarded sourcetype sets itself (the "great eight" less the
 * forwarder's event breaker, which lives on universal forwarders). */
export const PARSING_SETTINGS = ["LINE_BREAKER", "SHOULD_LINEMERGE", "TRUNCATE", "TIME_PREFIX", "TIME_FORMAT", "MAX_TIMESTAMP_LOOKAHEAD"] as const;

const TIME_CHECKS = new Set(["timestampFallback", "futureEvents", "ingestDelay", "parsing", "pastEvents"]);
// Splunk's own sourcetypes and those it ships pretrained rules for (as the build's parsing check).
const PRETRAINED = /^(splunkd|splunkd_access|splunk_web_access|splunkd_ui_access|audittrail|stash|stash_new|stash_hec|scheduler|metrics|mongod|kvstore|splunk_.*|access_combined|access_combined_wcookie|access_common|apache_error|cisco_syslog|csv|db2_diag|exim_main|exim_reject|iis|_?json|linux_messages_syslog|linux_secure|log4j|mysqld|mysqld_bin|mysqld_error|nagios|postfix_syslog|psv|sendmail_syslog|snort|syslog|tsv|w3c|weblogic_stdout|websphere_activity|websphere_core|websphere_trlog|windows_snare_syslog|wmi|(WinEventLog|XmlWinEventLog|WMI:|Perfmon:|osx_|asterisk_).*)$/;

const plural = (n: number, w: string) => `${n.toLocaleString()} ${w}${n === 1 ? "" : "s"}`;

/** Whether a sourcetype is fully onboarded: its events arrive, its parsing settings are its
 * own, its timestamps are clean, fields are extracted, it maps to a data model with the
 * model's fields, and something searches it. */
export function onboardingSteps(catalog: Catalog, st: Entity): OnboardingStep[] {
  const props = (st.properties ?? {}) as Record<string, unknown>;
  const observed = (props.observed ?? {}) as { eventCount?: number; lastSeen?: string };
  const parsing = props.parsing as Record<string, unknown> | undefined;
  const checks = st.health?.checks ?? [];
  const steps: OnboardingStep[] = [];

  const declared = props.kind === "declared";
  const events = Number(observed.eventCount ?? (declared ? 0 : NaN));
  steps.push({
    key: "events", label: "Events arrive",
    state: Number.isFinite(events) ? (events > 0 ? "done" : "todo") : "unknown",
    detail: declared && !(events > 0) ? "only declared by an input: no events counted for it on this stack"
      : Number.isFinite(events)
      ? events > 0 ? `${plural(events, "event")} in the inventory window${observed.lastSeen ? `, newest ${new Date(observed.lastSeen).toLocaleString()}` : ""}` : "no events in the inventory window"
      : "the build measured no events for it (usage data not collected)",
  });

  if (PRETRAINED.test(st.name)) {
    steps.push({ key: "parsing", label: "Parsing settings of its own", state: "done", detail: "Splunk ships its parsing settings (its own or a pretrained sourcetype)" });
  } else {
    const unset = PARSING_SETTINGS.filter((k) => !(parsing && k in parsing));
    const mergeOn = parsing && parsing.SHOULD_LINEMERGE !== undefined && String(parsing.SHOULD_LINEMERGE).toLowerCase() !== "false";
    steps.push({
      key: "parsing", label: "Parsing settings of its own",
      state: unset.length || mergeOn ? "todo" : "done",
      detail: unset.length || mergeOn
        ? [unset.length ? `not set: ${unset.join(", ")}` : "", mergeOn ? "SHOULD_LINEMERGE is on (slow; set a LINE_BREAKER and turn it off)" : ""].filter(Boolean).join("; ")
        : "line breaking, truncation and timestamp settings are all set",
    });
  }

  const timeIssues = checks.filter((c) => TIME_CHECKS.has(c.check) && c.status !== "ok");
  steps.push({
    key: "time", label: "Timestamps clean",
    state: timeIssues.length ? "todo" : Number.isFinite(events) ? "done" : "unknown",
    detail: timeIssues.length ? timeIssues.map((c) => c.message).join("; ") : Number.isFinite(events) ? "no timestamp, delay or parsing findings" : "not measured",
  });

  const fields = schemaFields(catalog, st).length;
  steps.push({
    key: "fields", label: "Fields extracted",
    state: fields ? "done" : "unknown",
    detail: fields ? `${plural(fields, "field")} sampled or defined` : "no fields in the catalog (none sampled or defined)",
  });

  const cim = cimCoverage(catalog, st);
  steps.push({
    key: "cim", label: "Mapped to a data model (CIM)",
    state: cim.models.length ? "done" : "todo",
    detail: cim.models.length
      ? `${cim.models.map((m) => m.displayName ?? m.name).join(", ")}${cim.pct !== undefined ? `; ${cim.cimFields.size} of its fields are model fields` : ""}`
      : "no tag or event type on it is used by a data model: CIM searches and ES detections do not see it",
  });

  let readers = 0;
  for (const x of catalog.edgesTo(st.id)) if (x.type === "reads") readers++;
  const used = readers > 0 || Object.keys((st.usage ?? {}) as object).some((k) => k !== "lastUsed" && Number((st.usage as Record<string, unknown>)[k]) > 0);
  steps.push({
    key: "used", label: "Searched",
    state: used ? "done" : "todo",
    detail: used ? (readers ? `${plural(readers, "object")} read it` : "searched ad hoc") : "nothing in the catalog reads it",
  });
  return steps;
}
