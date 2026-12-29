import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import type { Instance } from "../generated/catalog";
import { delvecatIdentity } from "../lib/delvecatIdentity";
import { exchangeStatus } from "../lib/exchangeStatus";
import { importOptions, readImportCheck, type ImportCheck } from "../lib/importSchedule";
import { IMPORT_SCHEDULE_NAME, readSchedule, type Schedule } from "../lib/schedule";
import { IN_SPLUNK } from "../lib/splunkSource";
import { staleImportDays } from "../lib/transfer";

/**
 * The exchange at a glance (Home): imported stacks not refreshed for days, and on a master a
 * scheduled import that fails or has stopped. The schedule and its last check are read only
 * on a master inside Splunk; the report is readable by publishers and admins only, so others
 * see the stacks' ages alone.
 */
export function ExchangeStatus({ instances, initial }: {
  instances: Instance[];
  /** What it starts with instead of asking Splunk (tests). */
  initial?: { schedule: Schedule | null; check: ImportCheck | null };
}) {
  const master = delvecatIdentity(instances)?.role === "master";
  const [read, setRead] = useState<{ schedule: Schedule | null; check: ImportCheck | null } | null>(initial ?? null);
  useEffect(() => {
    if (initial || !IN_SPLUNK || !master) return;
    let live = true;
    // Either can be refused (not a publisher) or missing (an older app): say nothing of it then.
    void Promise.all([
      readSchedule(undefined, IMPORT_SCHEDULE_NAME).catch(() => null),
      readImportCheck().catch(() => null),
    ]).then(([schedule, check]) => { if (live) setRead({ schedule, check }); });
    return () => { live = false; };
  }, [initial, master]);
  const schedule = master ? read?.schedule : null;
  const lines = exchangeStatus({
    instances,
    schedule,
    check: master ? read?.check : null,
    index: schedule?.enabled ? importOptions(schedule.search).index : undefined,
    staleDays: staleImportDays(),
  });
  if (!lines.length) return null;
  return (
    <ul className="plain-list exchange-status" aria-label="Imported stacks and the scheduled import">
      {lines.map((l) => (
        <li key={l.id}>
          <span className={`status-label status-${l.tone}`}>{l.tone === "critical" ? "Critical" : "Warning"}</span>{" "}
          {l.text}. <Link to={l.to}>{l.link}</Link>
        </li>
      ))}
    </ul>
  );
}
