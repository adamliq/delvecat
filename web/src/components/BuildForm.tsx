/** The Build page's options form and the list of the parts a build could not read in full.
 * They hold no state: the page keeps the options and checks them. */
import { Link } from "react-router-dom";
import type { Instance } from "../generated/catalog";
import { partRows } from "../lib/buildReport";
import {
  ALL_PARTS,
  DEFAULT_PARTS,
  DEFAULT_RSYSLOG_PATH,
  PART_GROUPS,
  type BuildOptions,
  type BuildStatus,
} from "../lib/splunkBuild";
import { PartsPicker } from "./PartsPicker";

const sameParts = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/** The parts that failed or were only partly read, in the names the Build page and the
 * coverage report use. */
export function BuildProblems({ failed }: { failed: NonNullable<BuildStatus["problems"]> }) {
  // In the names the Build page and the coverage report use, not connector ids.
  const rows = partRows(failed.map((p) => ({ connector: p.connector, status: p.status as "partial", message: p.message })));
  const nFailed = failed.filter((p) => p.status === "failed").length;
  const nPartial = failed.length - nFailed;
  const anyFailed = nFailed > 0;
  const parts = (n: number) => `${n} part${n === 1 ? "" : "s"}`;
  // Failed and partly read told apart: each line has its own mark too.
  const heading = [nFailed ? `${parts(nFailed)} failed` : "", nPartial ? `${nFailed ? nPartial : parts(nPartial)} only partly read` : ""]
    .filter(Boolean).join(", ");
  return (
    <div className={anyFailed ? "build-problems failed" : "build-problems partial"}>
      <p>
        <span aria-hidden="true">{anyFailed ? "✖ " : "⚠ "}</span>
        <strong>{heading}</strong>
      </p>
      <ul>
        {rows.map((r) => (
          <li key={r.connector} className={r.status === "failed" ? "is-failed" : "is-partial"}>
            <span className="problem-mark" aria-hidden="true">{r.status === "failed" ? "✖" : "⚠"}</span>
            <span>
              <strong>{r.part}</strong>
              <span className="visually-hidden"> ({r.status === "failed" ? "failed" : "partly read"})</span>{r.area !== "Splunk" && r.area !== "Processing" ? <span className="muted"> ({r.area})</span> : null}: {r.reason}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What is wrong with the options, each as the page checks it (empty or false: nothing). */
export interface OptionProblems {
  hostName: boolean;
  indexes: string[];
  rsyslogPaths: string;
  acsStack: string;
  importIndex: boolean;
  importHosts: string[];
}

/** The options a build (and the schedule) uses. ``others``: the stacks imported from
 * elsewhere that a build keeps; ``redacted``: a build that keeps none of them. */
export function BuildOptionsForm({ opts, edit, running, bad, indexNames, sharedIndex, checkedIndex, importNew, partial, others, redacted }: {
  opts: BuildOptions;
  edit: (change: Partial<BuildOptions>) => void;
  running: boolean;
  bad: OptionProblems;
  indexNames: string[];
  sharedIndex: string;
  checkedIndex?: string;
  importNew: boolean;
  partial: boolean;
  others: Instance[];
  redacted: boolean;
}) {
  const partCount = opts.parts.length;
  return (
    <section className="card build-form" id="build-options">
      <h2>Options</h2>
      {/* Wide screens: who this Delvecat is on the left, how it builds on the right. */}
      <div className="build-grid">
      <div className="build-col">
      <div className="field">
        <label htmlFor="build-instance">Instance id</label>
        <input
          id="build-instance"
          value={opts.instance}
          placeholder="this Splunk's server name"
          pattern="[A-Za-z0-9_-]+"
          onChange={(e) => edit({ instance: e.target.value })}
          disabled={running}
          aria-describedby="build-instance-hint"
        />
        <span className="muted small" id="build-instance-hint">Keep it the same between builds.</span>
      </div>
      <div className="field">
        <label htmlFor="build-name">Name</label>
        <input
          id="build-name"
          value={opts.instanceName}
          placeholder="e.g. Production search head"
          onChange={(e) => edit({ instanceName: e.target.value })}
          disabled={running}
        />
      </div>
      <fieldset className="field delvecat-role">
        <legend>This Delvecat</legend>
        <div className="role-ticks">
          {/* One of three: a radio group, not tick boxes that untick each other. */}
          {(["", "master", "slave"] as const).map((r) => (
            <label key={r || "none"} className="tick">
              <input
                type="radio"
                name="delvecat-role"
                value={r}
                checked={(opts.delvecatRole ?? "") === r}
                onChange={() => edit({ delvecatRole: r })}
                disabled={running}
              />{" "}
              {r === "master" ? "Master" : r === "slave" ? "Slave" : "Neither"}
              <span className="muted small"> {r === "master" ? "other stacks send their catalogs here" : r === "slave" ? "sends its catalog to a master" : "not shown in the top bar"}</span>
            </label>
          ))}
        </div>
        <span className="muted small">
          A master with slaves sending to it, step by step: <Link to="/help#master-slave">Setting up a master and slaves</Link> (Help).
        </span>
      </fieldset>
      <div className="field">
        <label htmlFor="build-host">Host name</label>
        <input
          id="build-host"
          value={opts.hostName ?? ""}
          placeholder="e.g. splunk-sh01.example.com"
          onChange={(e) => edit({ hostName: e.target.value })}
          disabled={running}
          aria-invalid={bad.hostName}
          aria-describedby="build-host-hint"
        />
        <span className={bad.hostName ? "error small" : "muted small"} id="build-host-hint">
          {bad.hostName ? "Letters, digits, dots, - and _ only." : "Shown with the role in the top bar after the next build."}
        </span>
      </div>
      </div>
      <div className="build-col">
      {opts.parts.includes("fields") && (
        <div className="field">
          <label htmlFor="build-field-indexes">Discover fields only in indexes</label>
          <input
            id="build-field-indexes"
            value={opts.fieldIndexes ?? ""}
            placeholder="all indexes"
            list="delvecat-index-names"
            onChange={(e) => edit({ fieldIndexes: e.target.value })}
            disabled={running}
            aria-invalid={bad.indexes.length > 0}
          />
          <span className="muted small">Comma-separated, * wildcards (e.g. web, app_*); empty for all.</span>
          <datalist id="delvecat-index-names">
            {indexNames.map((n) => (
              <option key={n} value={n} />
            ))}
          </datalist>
          {bad.indexes.length > 0 && (
            <span className="error">Not index names: {bad.indexes.join(", ")}</span>
          )}
        </div>
      )}
      {opts.parts.includes("rsyslog") && (
        <div className="field">
          <label htmlFor="build-rsyslog-paths">rsyslog files to read</label>
          <input
            id="build-rsyslog-paths"
            value={opts.rsyslogPaths ?? ""}
            placeholder={DEFAULT_RSYSLOG_PATH}
            onChange={(e) => edit({ rsyslogPaths: e.target.value })}
            disabled={running}
            aria-invalid={!!bad.rsyslogPaths}
            aria-describedby="build-rsyslog-paths-hint"
            autoComplete="off"
            spellCheck={false}
          />
          <span className="muted small" id="build-rsyslog-paths-hint">
            Comma-separated; empty for {DEFAULT_RSYSLOG_PATH}. The build reads this search head&apos;s own files, and only
            /etc/rsyslog.conf and /etc/rsyslog.d/&lt;name&gt;.conf (* in the name reads every match). For a separate syslog
            server, run <code>delvecat-ingest build --instance NAME --rsyslog-config FILE --out FILE</code> there and Combine the
            result.
          </span>
          {bad.rsyslogPaths && <span className="error">{bad.rsyslogPaths}</span>}
        </div>
      )}
      {opts.parts.includes("acsAllowlists") && (
        <div className="field">
          <label htmlFor="build-acs-stack">Splunk Cloud stack (ACS)</label>
          <input
            id="build-acs-stack"
            value={opts.acsStack ?? ""}
            placeholder="worked out from this stack's host name"
            onChange={(e) => edit({ acsStack: e.target.value })}
            disabled={running}
            aria-invalid={!!bad.acsStack}
            aria-describedby="build-acs-stack-hint"
            autoComplete="off"
            spellCheck={false}
          />
          <span className="muted small" id="build-acs-stack-hint">
            The name in https://&lt;stack&gt;.splunkcloud.com. Empty: the build tries this search head&apos;s host name, its
            last part and the tenant&apos;s stack, and keeps the one ACS takes the token for.
          </span>
          {bad.acsStack && <span className="error">{bad.acsStack}</span>}
        </div>
      )}
      <div className="field">
        <label htmlFor="build-timeout">Search time limit (seconds per search)</label>
        <input
          id="build-timeout"
          type="number"
          min={0}
          max={86400}
          step={30}
          className="input-seconds"
          value={opts.searchTimeout}
          onChange={(e) => edit({ searchTimeout: Math.max(0, Number(e.target.value) || 0) })}
          disabled={running}
        />
        <span className="muted small">A search running longer is cancelled and its part reported as timed out; 0 for no limit.</span>
      </div>
      <div className="field">
        <label htmlFor="build-import-index">Refresh stacks imported from index</label>
        <input
          id="build-import-index"
          value={opts.importIndex ?? ""}
          placeholder={`e.g. ${sharedIndex}`}
          list="delvecat-exchange-index"
          onChange={(e) => edit({ importIndex: e.target.value.trim() })}
          disabled={running}
          aria-invalid={bad.importIndex}
        />
        <span className="muted small">
          Leave empty to skip. Stacks imported from that index (Export and import, From an index) take their newest copy, sent by the same host.
        </span>
        <datalist id="delvecat-exchange-index"><option value={sharedIndex} /></datalist>
        {checkedIndex && opts.importIndex && !bad.importIndex && opts.importIndex !== checkedIndex && (
          <span className="notice small">
            The scheduled import checks index <code>{checkedIndex}</code>: builds and checks each leave the stacks imported from
            the other index alone. Use the same index in both, unless two are meant.
          </span>
        )}
        {bad.importIndex && (
          <span className="error">Not an index name (letters, digits, _ and -, up to 80 characters)</span>
        )}
      </div>
      {opts.importIndex && !bad.importIndex && (
        <div className="field">
          <label className="choice">
            <input type="checkbox" checked={importNew} onChange={(e) => edit({ importNew: e.target.checked })} disabled={running} />
            <span>Also import new stacks sent to <code>{opts.importIndex}</code></span>
          </label>
          <span className="muted small">
            Each build also imports the stacks not in the catalog yet (never this stack's own, nor one imported already; a stack sent by two hosts waits for you).
            Off: you import new stacks yourself (Imports tab).
          </span>
          {importNew && (
            <>
              <label htmlFor="build-import-hosts">Only from hosts (optional)</label>
              <input
                id="build-import-hosts"
                value={opts.importHosts ?? ""}
                placeholder="any host; or e.g. es-sh01, idx-cm.example.com"
                onChange={(e) => edit({ importHosts: e.target.value })}
                disabled={running}
                aria-invalid={bad.importHosts.length > 0}
                aria-describedby="build-import-hosts-hint"
                autoComplete="off"
                spellCheck={false}
              />
              <span className="muted small" id="build-import-hosts-hint">
                Comma-separated, as the Imports tab lists them. Empty: from any host that forwards into the index. A sender can claim any host name: let only the stacks
                meant to send forward here, or name only hosts whose forwarding you control.
              </span>
              {bad.importHosts.length > 0 && (
                <span className="error">Not host names: {bad.importHosts.join(", ")} (letters, digits, dots, - and _)</span>
              )}
            </>
          )}
        </div>
      )}
      <div className="field">
        <label htmlFor="build-redact">Redaction</label>
        <select
          id="build-redact"
          value={opts.redact}
          onChange={(e) => edit({ redact: e.target.value as BuildOptions["redact"] })}
          disabled={running}
        >
          <option value="none">none</option>
          <option value="internal">internal: drop personal names, keep only email domains</option>
        </select>
      </div>
      </div>
      </div>
      <details className="parts-details">
        <summary>
          <strong>Parts to read</strong>{" "}
          <span className="muted">
            {partCount === ALL_PARTS.length ? `all ${ALL_PARTS.length}` : `${partCount} of ${ALL_PARTS.length}`} selected
            {sameParts(opts.parts, DEFAULT_PARTS) ? " (the defaults)" : ""}
          </span>{" "}
          <span className="link-like">Change</span>
        </summary>
        <div className="parts-reset">
          <span className="muted small">
            {sameParts(opts.parts, DEFAULT_PARTS)
              ? "The default parts are selected."
              : "Starts from the last build's selection."}
          </span>
          <button
            type="button"
            className="btn btn-small"
            onClick={() => edit({ parts: DEFAULT_PARTS })}
            disabled={running || sameParts(opts.parts, DEFAULT_PARTS)}
          >
            Reset to defaults
          </button>
        </div>
        <PartsPicker
          groups={PART_GROUPS}
          selected={opts.parts}
          onChange={(parts) => edit({ parts })}
          disabled={running}
        />
      </details>
      {partial && opts.parts.length > 0 && (
        <p className="notice">
          Only the selected parts are read: the published catalog will hold just what they find, and replaces
          the current one. Use <strong>Select all</strong> for a complete catalog.
        </p>
      )}
      {others.length > 0 && (
        <p className="notice">
          The current catalog also has {others.map((i) => i.name).join(", ")}, imported from other stacks
          or merged outside Splunk.{" "}
          {redacted ? (
            <>
              A redacted catalog keeps no stacks imported from others: this build replaces the whole catalog with
              this Splunk&apos;s part alone, and drops them.{" "}
              {opts.redact === "internal"
                ? "Build with Redaction none to keep them."
                : "The current catalog is redacted; import them again after a build without redaction."}
            </>
          ) : (
            <>
              A build here replaces only this Splunk&apos;s part and keeps them (import them again to refresh
              them).
            </>
          )}
        </p>
      )}
      {/* One Build now, at the top: these options are what it uses. */}
      <p className="muted small build-form-foot">
        <strong>Build now</strong> under{" "}
        <a href="#build-current" onClick={(e) => { e.preventDefault(); document.getElementById("build-current")?.scrollIntoView({ block: "start" }); }}>Current catalog</a>{" "}
        uses these options, and so does the schedule.
      </p>
    </section>
  );
}
