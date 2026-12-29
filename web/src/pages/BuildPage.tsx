import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { jumpTo } from "../lib/motion";
import { Link, useSearchParams } from "react-router-dom";
import { useCatalogState } from "../lib/CatalogContext";
import { TransferPanel } from "../components/TransferPanel";
import { AzureDiagnosticsPanel } from "../components/AzureDiagnosticsPanel";
import { AzureSubscriptionsPanel, AzureTenantsPanel } from "../components/AzureTenantsPanel";
import { IngestPipelinesPanel } from "../components/IngestPipelinesPanel";
import { CloudAllowlistPanel } from "../components/CloudAllowlistPanel";
import { ImportProgress } from "../components/ImportProgress";
import { exchangeIndex } from "../lib/transfer";
import { SchedulePanel } from "../components/SchedulePanel";
import { ImportSchedulePanel } from "../components/ImportSchedulePanel";
import { SetupCard } from "../components/SetupCard";
import { BuildOptionsForm, BuildProblems } from "../components/BuildForm";
import { waitingWords, type ImportCheck } from "../lib/importSchedule";
import { LastBuild } from "../components/LastBuild";
import { SectionNav } from "../components/SectionNav";
import { ImportsOverview, type ImportSummary } from "../components/ImportsOverview";
import { onTabKeys } from "../lib/tabKeys";
import {
  buildJobState,
  type BuildOptions,
  invalidHosts,
  invalidIndexes,
  rsyslogPathsProblem,
  acsStackProblem,
  isHostName,
  isImportIndex,
  ALL_PARTS,
  DEFAULT_PARTS,
  DEFAULT_SEARCH_TIMEOUT,
  PART_GROUPS,
  type BuildStatus,
  cancelBuild,
  canBuild,
  heldBy,
  lastBuild,
  readBuildStatus,
  settleRunning,
  startBuild,
  startingOptions,
} from "../lib/splunkBuild";
import { readPointer, type Pointer } from "../lib/splunkSource";
import "./BuildPage.css";

const POLL_MS = 2000;

function when(iso?: string) {
  return iso ? new Date(iso).toLocaleString() : "";
}

function seconds(from?: string, to?: string) {
  if (!from) return "";
  const s = Math.max(0, Math.round(((to ? Date.parse(to) : Date.now()) - Date.parse(from)) / 1000));
  return s < 90 ? `${s} s` : `${Math.round(s / 60)} min`;
}

/** Build the catalog of this Splunk on demand (Splunk app only). */
export function BuildPage() {
  const { full: state, reload, showAllowlists } = useCatalogState();
  const bundle = state.status === "ready" ? state.catalog.bundle : null;
  const entities = state.status === "ready" ? state.catalog.entities : null;
  const [allowed, setAllowed] = useState<boolean | null>(null);
  // Why it could not be checked whether this user may build (the check itself failed).
  const [allowedError, setAllowedError] = useState<string | null>(null);
  const [pointer, setPointer] = useState<Pointer | null>(null);
  const [status, setStatus] = useState<BuildStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [opts, setOpts] = useState<BuildOptions>({
    parts: DEFAULT_PARTS,
    searchTimeout: DEFAULT_SEARCH_TIMEOUT,
    redact: "none",
    instance: "",
    instanceName: "",
  });
  // Whether the person has changed the form: then nothing fills it any more.
  const touched = useRef(false);
  const edit = (change: Partial<BuildOptions>) => {
    touched.current = true;
    setOpts((o) => ({ ...o, ...change }));
  };
  // The build status as first read (null when there is none): the form starts from it.
  const [firstStatus, setFirstStatus] = useState<{ status: BuildStatus | null } | null>(null);
  const filled = useRef({ catalog: false, status: false });
  // The search this page started: followed until it ends, whatever the status says.
  const watch = useRef<{ sid: string; startedAt: string } | null>(null);
  const [watching, setWatching] = useState(false);
  const reloadedFor = useRef<string | null>(null);
  const statusRef = useRef<HTMLHeadingElement>(null);

  const refresh = useCallback(async () => {
    const [read, p] = await Promise.all([readBuildStatus(), readPointer().catch(() => null)]);
    // A "running" status whose search is gone was cancelled or died. Another account's
    // search is not visible to non-admins (403): it runs as far as this page can tell.
    const s = read?.state === "running" ? settleRunning(read, await buildJobState(read.sid)) : read;
    setFirstStatus((f) => f ?? { status: s });
    const w = watch.current;
    if (w && s?.sid === w.sid && s.state !== "running") {
      watch.current = null; // ours, and finished
    } else if (w && s?.sid !== w.sid) {
      // Not (yet) reported by our build: starting, or it failed before writing a status.
      const job = await buildJobState(w.sid);
      if (!job || (job !== "hidden" && (job.isDone || job.isFailed))) {
        watch.current = null;
        setError((job && job.messages.join("; ")) || "The build ended without reporting. See the search in Splunk's Jobs.");
      } else {
        setStatus({ state: "running", sid: w.sid, user: "you", startedAt: w.startedAt, updatedAt: w.startedAt, step: "starting" });
        setPointer(p);
        setWatching(true);
        return s;
      }
    }
    setWatching(!!watch.current);
    setStatus(s);
    setPointer(p);
    return s;
  }, []);

  useEffect(() => {
    canBuild().then(setAllowed).catch((e: unknown) => {
      setAllowed(false);
      setAllowedError(e instanceof Error ? e.message : String(e));
    });
    refresh().catch((e: Error) => {
      setFirstStatus((f) => f ?? { status: null });
      setError(e.message);
    });
  }, [refresh]);

  // The last build's options, and the same instance id as the catalog being replaced (so
  // versions and "first seen" carry over). The catalog usually comes before the status:
  // fill from it at once, then again when the status comes, unless the form was changed.
  useEffect(() => {
    if (touched.current) return;
    const f = filled.current;
    if ((!bundle || f.catalog) && (!firstStatus || f.status)) return;
    f.catalog ||= !!bundle;
    f.status ||= !!firstStatus;
    // Under an import or a publish holding the status: the build it replaced.
    setOpts((o) => ({ ...o, ...startingOptions(bundle?.instances ?? [], firstStatus?.status ?? null) }));
  }, [bundle, firstStatus]);
  // This Delvecat's role is known once the form was filled from both (set with the fill
  // above, so the same render has it): before, a master would be taken for none.
  const [roleKnown, setRoleKnown] = useState(false);
  useEffect(() => {
    if (firstStatus && state.status !== "loading") setRoleKnown(true);
  }, [firstStatus, state.status]);

  const running = status?.state === "running";
  // An import, a removal or a publish from outside writing the catalog: builds wait.
  const held = heldBy(status);
  const shown = lastBuild(status);
  useEffect(() => {
    if (!running && !watching && !held) return;
    const t = setInterval(() => void refresh().catch(() => undefined), POLL_MS);
    return () => clearInterval(t);
  }, [running, watching, held, refresh]);

  // Show the new catalog as soon as a build finishes: one started here, or one that was
  // running when the page was opened (by someone else, or before the page was reopened).
  // ... and when an import or publish from outside has finished writing it.
  const wasHeld = useRef(false);
  useEffect(() => {
    if (held) wasHeld.current = true;
    else if (wasHeld.current) {
      wasHeld.current = false;
      void reload();
    }
  }, [held, reload]);
  useEffect(() => {
    if (status?.state === "running") reloadedFor.current ??= "";
    if (status?.state === "done" && !status.dryRun && reloadedFor.current !== status.sid) {
      if (reloadedFor.current !== null) void reload();
      reloadedFor.current = status.sid;
    }
  }, [status, reload]);

  const start = async (replaceSmaller = false) => {
    setError(null);
    setBusy(true);
    try {
      reloadedFor.current = reloadedFor.current ?? "";
      const sid = await startBuild({ ...opts, webUrl: window.location.origin, replaceSmaller });
      watch.current = { sid, startedAt: new Date().toISOString() };
      setWatching(true);
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // Only while field discovery is selected: otherwise the option is hidden and not sent.
  const badIndexes = opts.parts.includes("fields") ? invalidIndexes(opts.fieldIndexes ?? "") : [];
  // A build would leave the refresh out rather than run it with a name Splunk refuses.
  const badImportIndex = !!opts.importIndex && !isImportIndex(opts.importIndex);
  const badHostName = !!opts.hostName?.trim() && !isHostName(opts.hostName.trim());
  // Only with an index to import from: otherwise the option is not sent.
  // Saved options from before the switch: a host list meant importing new stacks.
  const importNew = opts.importNew ?? !!opts.importHosts?.trim();
  const badImportHosts = opts.importIndex && importNew ? invalidHosts(opts.importHosts ?? "") : [];
  // Only while the rsyslog part is selected: otherwise the option is hidden and not sent.
  const badRsyslogPaths = opts.parts.includes("rsyslog") ? rsyslogPathsProblem(opts.rsyslogPaths ?? "") : "";
  const badAcsStack = opts.parts.includes("acsAllowlists") ? acsStackProblem(opts.acsStack ?? "") : "";
  const invalid = badIndexes.length > 0 || badImportIndex || badHostName || badImportHosts.length > 0 || !!badRsyslogPaths || !!badAcsStack;
  // A build of no part would publish (or schedule) a catalog of next to nothing.
  const cannotBuild = opts.parts.length === 0 || invalid;
  const indexNames = useMemo(() => [
    ...new Set((bundle?.entities ?? []).filter((e) => e.type === "index").map((e) => e.name)),
  ].sort(), [bundle]);
  // Field discovery is optional; leaving anything else out makes a partial catalog.
  const partial = DEFAULT_PARTS.some((id) => !opts.parts.includes(id));
  // The stacks imported from elsewhere: a build keeps them and replaces the rest.
  const builds = opts.instance.trim() || shown?.instance;
  const others = (bundle?.instances ?? []).filter((i) => i.imported && i.id !== builds);
  // ... except a redacted build, or a build over a redacted catalog: those keep none.
  const redacted = opts.redact === "internal" || !!bundle?.redaction;
  const failed = (shown?.problems ?? []).filter((p) => p.status !== "skipped");

  const partCount = opts.parts.length;
  const summary = `${partCount === ALL_PARTS.length ? `All ${ALL_PARTS.length}` : `${partCount} of ${ALL_PARTS.length}`} parts · Redaction ${opts.redact}`;
  const go = (replaceSmaller = false) => {
    if (replaceSmaller && shown?.state === "failed" && shown.reason === "smaller" &&
      !window.confirm(`Replace the catalog's ${shown.previousEntities?.toLocaleString() ?? "current"} objects with ${shown.entities?.toLocaleString() ?? "fewer"}? The objects this build did not read stay hidden from everyone until a full build.`)) return;
    void start(replaceSmaller).then(() => {
      statusRef.current?.scrollIntoView({ block: "nearest" });
      statusRef.current?.focus();
    });
  };
  // What the status box says, announced on its own: the step and how it ended, not the
  // elapsed time the box shows (it changes at every poll).
  const shownTitle = !shown ? "" : running
    ? "Building"
    : shown.state === "done"
      ? "Last build"
      : shown.reason === "smaller"
        ? "Last build was not published"
        : "Last build failed";
  const heldTitle = held ? (held.state === "importing" ? "Import in progress" : "Publishing in progress") : "";
  const announce = error ?? (held ? `${heldTitle}: ${held.step}.`
    : !shown ? ""
    : running ? `${shownTitle}: ${stepLabel(shown.step)}.`
    : shown.state === "done" ? `${shownTitle}${shown.dryRun ? " (dry run)" : ""}: ${shown.entities?.toLocaleString() ?? "?"} objects.`
    : `${shownTitle}.`);
  const buildButton = () => (
    <button type="button" className="btn btn-primary" onClick={() => go(false)} disabled={busy || running || !!held || cannotBuild}>
      {running ? "Building…" : busy ? "Starting…" : "Build now"}
    </button>
  );

  // Build (the catalog, its options and schedule) and Imports (other stacks, Azure, pipelines):
  // two shorter pages, in the address so a link opens the right one.
  const [params, setParams] = useSearchParams();
  const tab: "build" | "imports" = params.get("tab") === "imports" ? "imports" : "build";
  const setTab = (t: typeof tab) => setParams((p) => {
    const n = new URLSearchParams(p);
    if (t === "build") n.delete("tab"); else n.set("tab", t);
    return n;
  }, { replace: true });
  // ?section= (links from other pages, e.g. "import the diagnostic settings"): open on that panel.
  const section = params.get("section");
  useEffect(() => {
    if (!section || !/^build-[a-z-]+$/.test(section)) return;
    if (tab === "imports") { requestAnimationFrame(() => jumpTo(document.getElementById(section))); return; }
    // The Build tab's panels (the scheduled import, from Home) appear once Splunk answers:
    // look again for a few seconds, then give up quietly.
    let tries = 0;
    const timer = setInterval(() => {
      const el = document.getElementById(section);
      if (el || ++tries >= 20) { clearInterval(timer); if (el) jumpTo(el); }
    }, 250);
    return () => clearInterval(timer);
  }, [tab, section]);
  const [summaries, setSummaries] = useState<Record<string, ImportSummary | null>>({});
  const reportFor = useCallback((id: string) => (s: ImportSummary | null) => setSummaries((m) => (m[id] === s ? m : { ...m, [id]: s })), []);
  const onDiag = useMemo(() => reportFor("build-azure"), [reportFor]);
  const onTenants = useMemo(() => reportFor("build-azure-tenants"), [reportFor]);
  const onSubs = useMemo(() => reportFor("build-azure-subscriptions"), [reportFor]);
  const onAllow = useMemo(() => reportFor("build-cloud-allowlist"), [reportFor]);
  const onPipes = useMemo(() => reportFor("build-ingest-pipelines"), [reportFor]);
  const stacks = (bundle?.instances ?? []).filter((i) => i.imported).length;
  // New stacks the scheduled import left for a person (several hosts send them, or a newer
  // version): counted here so the Imports overview does not read as if nothing waits.
  const [waitingNames, setWaitingNames] = useState<string[]>([]);
  const onCheck = useCallback((c: ImportCheck | null) => setWaitingNames(c?.needsDecision ?? []), []);
  // The index the scheduled import checks (while it runs), and those stacks here came from:
  // Options, the scheduled import and Look for catalogs start from the same one.
  const [checkedIndex, setCheckedIndex] = useState<string | undefined>(undefined);
  const importedIndexes = useMemo(() => (bundle?.instances ?? []).map((i) => i.imported?.index), [bundle]);
  const sharedIndex = exchangeIndex({ schedule: checkedIndex, build: opts.importIndex, imported: importedIndexes });
  // Less those imported since the check (from the Imports tab): the next check would not
  // list them again either.
  const waitingStacks = useMemo(() => {
    const here = new Set((bundle?.instances ?? []).map((i) => i.name || i.id));
    return waitingNames.filter((n) => !here.has(n)).length;
  }, [waitingNames, bundle]);
  const transferText = [
    stacks ? `${stacks.toLocaleString()} stack${stacks === 1 ? "" : "s"} imported from others` : "no other stacks imported",
    waitingStacks ? waitingWords(waitingStacks) : "",
  ].filter(Boolean).join("; ");

  return (
    <div className="stack build-page" data-sections>
      <h1>Build the catalog</h1>
      <p className="muted">
        Reads this Splunk&apos;s configuration and usage with <strong>your</strong> permissions (read-only) and
        publishes the catalog to this app for everyone with the <code>delvecat_user</code> role. It runs as a
        Splunk search, usually in under a minute.
      </p>
      <div className="tabs topo-tabs" role="tablist" aria-label="Build page" onKeyDown={onTabKeys}>
        {([["build", "Build"], ["imports", "Imports"]] as const).map(([id, label]) => (
          <button key={id} id={`build-tab-${id}`} type="button" role="tab" aria-selected={tab === id} aria-controls={`build-panel-${id}`}
            tabIndex={tab === id ? 0 : -1} className={tab === id ? "tab active" : "tab"} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>
      <SectionNav deps={`${!!allowed}:${tab}`} />

      {/* Both stay mounted (what is typed, found or opened stays); the other is hidden. */}
      <div id="build-panel-build" role="tabpanel" aria-labelledby="build-tab-build" className="stack" hidden={tab !== "build"}>
      <section className="card" id="build-current">
        <h2>Current catalog</h2>
        {bundle ? (
          <p>
            {bundle.entities.length.toLocaleString()} objects across {bundle.instances.length} instance
            {bundle.instances.length === 1 ? "" : "s"} ({bundle.instances.map((i) => i.name).join(", ")}).
            {pointer?.publishedAt && (
              <>
                {" "}
                Published {when(pointer.publishedAt)}
                {pointer.publishedBy && <> by {pointer.publishedBy}</>}.
              </>
            )}
          </p>
        ) : (
          <p className="muted">No catalog has been published yet.</p>
        )}
        {allowed && (
          <div className="actions">
            {buildButton()}
            {running && status && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setError(null);
                  void cancelBuild(status.sid).then(refresh).catch((e: Error) => setError(e.message));
                }}
              >
                Cancel
              </button>
            )}
            <span className="muted small">
              {summary} · <a href="#build-options" onClick={(e) => { e.preventDefault(); document.getElementById("build-options")?.scrollIntoView({ block: "start" }); }}>Change</a>
            </span>
          </div>
        )}
        {allowedError && (
          <p className="error">Could not check whether you can build ({allowedError}). Reload the page to try again.</p>
        )}
        {allowed === false && !allowedError && (
          <p className="notice">
            Building needs the <code>delvecat_publisher</code> role (or admin). Ask a Splunk admin, or have the
            catalog built and published with <code>delvecat-ingest publish</code>.
          </p>
        )}

        {/* Where the button is: what the build is doing, how it ended, and any error. */}
        <p className="visually-hidden" aria-live="polite">{announce}</p>
        <BuildStatusView error={error} held={held} heldTitle={heldTitle} shown={shown} shownTitle={shownTitle} running={running}
          statusRef={statusRef} failed={failed} canBuild={!!allowed} onReplace={() => go(true)} disabled={busy || running || !!held || cannotBuild} />

      </section>
      {bundle && (
        <section className="card" id="build-last">
          <h2>Last catalog build</h2>
          <LastBuild bundle={bundle} status={shown} />
        </section>
      )}

      {allowed && (
        <BuildOptionsForm opts={opts} edit={edit} running={running} indexNames={indexNames} sharedIndex={sharedIndex} checkedIndex={checkedIndex}
          importNew={importNew} partial={partial} others={others} redacted={redacted}
          bad={{ hostName: badHostName, indexes: badIndexes, rsyslogPaths: badRsyslogPaths, acsStack: badAcsStack, importIndex: badImportIndex, importHosts: badImportHosts }} />
      )}

      {allowed && (
        <SchedulePanel
          options={opts}
          role={roleKnown ? (opts.delvecatRole ?? "") : undefined}
          lastRun={lastBuildAt(status)}
          imported={others.map((i) => ({ id: i.id, name: i.name ?? i.id }))}
          blocked={
            opts.parts.length === 0
              ? "Select at least one part above first."
              : invalid
                ? "Correct the options above first."
                : undefined
          }
        />
      )}

      {/* For the master other stacks send their catalogs to: import them between builds. */}
      {allowed && (
        <ImportSchedulePanel role={roleKnown ? (opts.delvecatRole ?? "") : undefined}
          onImported={() => { void refresh(); reload(); }} onCheck={onCheck} onIndex={setCheckedIndex}
          buildIndex={opts.importIndex} importedIndexes={importedIndexes} bundle={bundle} />
      )}

      {/* What the app needs here (roles, KV store, endpoints, exchange index): folded, read-only. */}
      {allowed && <SetupCard index={sharedIndex} />}

      </div>

      <div id="build-panel-imports" role="tabpanel" aria-labelledby="build-tab-imports" className="stack" hidden={tab !== "imports"}>
      <p className="muted small">
        Add to what the build reads: catalogs of other stacks, and what Splunk cannot read itself (Azure diagnostic
        settings, tenant and subscription names, Ingest Processor pipelines, Splunk Cloud IP allowlists). Imports are kept in this app and join the catalog for everyone.
      </p>
      <ImportsOverview items={[
        { id: "build-transfer", title: "Export and import", summary: { text: transferText, ...(waitingStacks ? { tone: "warning" as const } : {}) } },
        { id: "build-azure", title: "Azure diagnostic settings", summary: summaries["build-azure"] },
        { id: "build-azure-tenants", title: "Azure tenant names", summary: summaries["build-azure-tenants"] },
        { id: "build-azure-subscriptions", title: "Azure subscription names", summary: summaries["build-azure-subscriptions"] },
        { id: "build-ingest-pipelines", title: "Ingest Processor pipelines", summary: summaries["build-ingest-pipelines"] },
        { id: "build-cloud-allowlist", title: "Splunk Cloud IP allowlists", summary: summaries["build-cloud-allowlist"] },
      ]} />

      <TransferPanel bundle={bundle} canImport={!!allowed} inSplunk defaultIndex={sharedIndex} onImported={() => { void refresh(); reload(); }} />

      <AzureDiagnosticsPanel entities={entities} canImport={!!allowed} onSummary={onDiag} />
      <AzureTenantsPanel entities={entities} canImport={!!allowed} onSummary={onTenants} />
      <AzureSubscriptionsPanel entities={entities} canImport={!!allowed} onSummary={onSubs} />
      <IngestPipelinesPanel entities={entities} canImport={!!allowed} onSummary={onPipes} />
      <CloudAllowlistPanel instances={bundle?.instances ?? null} canImport={!!allowed} onSummary={onAllow} showAllowlists={showAllowlists} />
      </div>
    </div>
  );
}

/** Where the Build button is: what the build is doing, how it ended, and any error.
 * ``statusRef``: the heading the page moves the focus to once a build starts. */
function BuildStatusView({ error, held, heldTitle, shown, shownTitle, running, statusRef, failed, canBuild, onReplace, disabled }: {
  error: string | null;
  held: BuildStatus | null;
  heldTitle: string;
  shown: BuildStatus | null;
  shownTitle: string;
  running: boolean;
  statusRef: RefObject<HTMLHeadingElement | null>;
  failed: NonNullable<BuildStatus["problems"]>;
  /** May build (then a build not published can replace the catalog anyway). */
  canBuild: boolean;
  onReplace: () => void;
  /** Building is not possible now (one runs, or the options are wrong). */
  disabled: boolean;
}) {
  return (
    <div className="build-status">
      {error && <p className="error">{error}</p>}
      {held && (
        <div className="build-status-box">
          <h3 ref={statusRef} tabIndex={-1}>{heldTitle}</h3>
          <p>
            <strong>{held.step}</strong> · started by {held.user} {seconds(held.startedAt)} ago. Builds wait
            until it has finished.
          </p>
          {held.progress && <ImportProgress percent={held.progress.percent} stage={held.progress.stage} />}
        </div>
      )}
      {shown && (
        <div className={`build-status-box${shown.state === "failed" ? " failed" : ""}`}>
          <h3 ref={held ? undefined : statusRef} tabIndex={-1}>{shownTitle}</h3>
          {running && (
            <p>
              <strong>{stepLabel(shown.step)}</strong> · started by {shown.user} {seconds(shown.startedAt)} ago
            </p>
          )}
          {shown.state === "done" && (
            <>
              <p>
                {shown.dryRun ? "Dry run: " : ""}
                {shown.entities?.toLocaleString()} objects and {shown.edges?.toLocaleString()} relationships
                from <code>{shown.instance}</code>, built by {shown.user} on {when(shown.finishedAt)} in{" "}
                {seconds(shown.startedAt, shown.finishedAt)}. <Link to="/">Open the catalog</Link>
              </p>
              {failed.length > 0 && <BuildProblems failed={failed} />}
            </>
          )}
          {shown.state === "failed" && shown.reason === "smaller" && (
            <div className="notice">
              <p>
                <strong>Not published.</strong> This build found {shown.entities?.toLocaleString()} objects (not counting fields); the
                current catalog has {shown.previousEntities?.toLocaleString()}.{" "}
                {shown.partial
                  ? "Only some parts were selected, so the new catalog holds only what they read; publishing it would hide the rest from everyone."
                  : `${shown.user} probably sees less of this Splunk than whoever built the current one, so publishing would hide objects from everyone.`}
              </p>
              <p>{shown.partial ? "Select all parts, or replace the catalog anyway." : "Build as an admin, or replace the catalog anyway."}</p>
              {canBuild && (
                <button type="button" className="btn" onClick={onReplace} disabled={disabled}>
                  Build and replace anyway
                </button>
              )}
            </div>
          )}
          {shown.state === "failed" && shown.reason !== "smaller" && (
            <p className="error">
              {shown.message} (started by {shown.user} on {when(shown.startedAt)}, search{" "}
              <code>{shown.sid}</code>)
            </p>
          )}
        </div>
      )}
    </div>
  );
}

/** When the last build ended (failed ones too: the scheduler ran it), for the schedule's
 * overdue flag; undefined while one runs or none is known. Under an import or a publish
 * holding the status, the build it replaced. */
export function lastBuildAt(status: BuildStatus | null): string | undefined {
  const b = status?.state === "importing" || status?.state === "publishing" ? status.last : status;
  if (!b || b.state === "running") return undefined;
  return b.finishedAt ?? b.updatedAt;
}

/** A build step as people read it: "splunk.dashboards" is the Dashboards part. */
const PART_LABEL = new Map(PART_GROUPS.flatMap((g) => g.parts.map((p) => [p.id, p.label] as const)));
export function stepLabel(step: string): string {
  const m = /^[a-z]+\.([A-Za-z0-9]+)/.exec(step);
  const label = m && PART_LABEL.get(m[1]);
  return label ? `Reading ${label.replace(/ \(.*\)$/, "")}` : step.charAt(0).toUpperCase() + step.slice(1);
}
