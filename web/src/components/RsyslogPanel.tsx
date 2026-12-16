import { useId, useMemo, useState, type ReactNode } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { CHECK_TITLES } from "../lib/findings";
import { entityPath } from "../lib/routes";
import {
  configOf,
  DEFAULT_RULESET,
  destinationId,
  destinationOf,
  escapesControlCharacters,
  evaluate,
  FACILITY_NAMES,
  filterRedacted,
  filterText,
  hostFromEvent,
  hostVerdict,
  pathSegments,
  receivedText,
  rulesetsOf,
  SEVERITY_NAMES,
  usesPriority,
  type HostVerdict,
  type RsyslogConfig,
  type RsyslogDestination,
  type RsyslogNote,
  type RsyslogRule,
  type RsyslogTemplate,
  type Evaluation,
  type TestMessage,
} from "../lib/rsyslog";
import { DataTable, type Column } from "./DataTable";

/** Settings the panels show, left out of the page's list of other settings (by type: other
 * types use some of the same names). */
const OWN_KEYS: Record<string, ReadonlySet<string>> = {
  rsyslogConfig: new Set(["listeners", "globals", "globalLines", "rulesets", "templates", "rules", "lint", "notes", "includes", "unparsedLines", "legacyModes"]),
  rsyslogDestination: new Set(["key", "config", "kind", "template", "pathTemplate", "pathParts", "globPath", "directory", "hostProperty", "hostSegment", "rules", "catchAll", "remote", "templateMissing", "lint", "notes", "protocol", "target", "port"]),
};
export const rsyslogOwnKeys = (type: string): ReadonlySet<string> | undefined => OWN_KEYS[type];

/** Titles of what the parser notes (the findings are health checks, titled in findings.ts). */
const NOTE_TITLES: Record<string, string> = {
  catchAllNoStop: "Catch-all without stop",
  checkError: "Checks not run",
  checkStopped: "Checks stopped early",
  commentedOut: "Commented-out rules",
  deadAction: "Action after stop",
  defaultRulesetQueue: "Default ruleset with its own queue",
  dirMode: "Folders open to every local user",
  duplicateStop: "Second stop",
  duplicateTemplate: "Template defined twice",
  hostFromSender: "Host name set by the sender",
  includeNotRead: "Included files not read",
  leadingDotStar: "Needless .* in a regex",
  listCut: "List shortened",
  listenerNoRuleset: "Listener without a ruleset",
  noMatchFolder: "Name written when a regex does not match",
  noRateLimit: "No rate limit",
  preserveCase: "Host names lower-cased",
  rateLimit: "Rate limit",
  readError: "Part not read",
  readLimit: "Reading limit reached",
  regexNotChecked: "Regex not checked",
  rulesetLeaks: "Ruleset still current at the end",
  rulesetUndefined: "Ruleset not defined here",
  unparsed: "Statements not recognised",
  unusedTemplate: "Unused template",
};
const noteTitle = (check: string) => CHECK_TITLES[check] ?? NOTE_TITLES[check] ?? check;

const STATUS: Record<string, { text: string; cls: string; title: string }> = {
  shadowed: { text: "Shadowed", cls: "status-warning", title: "An earlier rule catches the messages it was written for and stops: it never gets them." },
  partlyShadowed: { text: "Partly shadowed", cls: "status-warning", title: "An earlier rule catches some of the messages it was written for and stops." },
  disabled: { text: "Commented out", cls: "status-unknown", title: "Shown for reference: it does not run." },
  refused: { text: "Turned off by rsyslog", cls: "status-warning", title: "rsyslog does not know the property or the compare operation its filter uses, so it turns the rule and its actions off: it never runs." },
};

const ruleState = (r: RsyslogRule) => STATUS[r.status ?? ""] ?? (r.refused ? STATUS.refused : r.disabled ? STATUS.disabled : undefined);

function RuleStatus({ rule, why }: { rule: RsyslogRule; why?: string }) {
  const s = ruleState(rule);
  if (!s) return <span className="muted">Runs</span>;
  return <span className={`status-label ${s.cls}`} title={why ?? s.title}>{s.text}</span>;
}
const statusText = (r: RsyslogRule) => ruleState(r)?.text ?? "Runs";

function Filter({ rule }: { rule: RsyslogRule }) {
  return (
    <>
      <code className="rsyslog-code">{filterText(rule.filter)}</code>
      {filterRedacted(rule.filter) && <span className="muted small"> (what it compares with is left out of this catalog)</span>}
    </>
  );
}

const stackName = (catalog: Catalog, id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;

/** Where a rule's actions send its messages: the destinations' pages, a ruleset it calls. */
function Writes({ catalog, instance, rule }: { catalog: Catalog; instance: string; rule: RsyslogRule }) {
  const acts = (rule.actions ?? []).filter((a) => a.type !== "stop" && !a.dead);
  const items: ReactNode[] = acts.map((a, i) => {
    if (a.type === "dynafile" || a.type === "file" || a.type === "forward") {
      const dest = a.destination ? catalog.byId.get(destinationId(instance, a.destination)) : undefined;
      const text = a.type === "dynafile" ? dest?.displayName ?? a.template ?? "?"
        : a.type === "file" ? a.path ?? dest?.name ?? "?"
        : `forward to ${a.target ? `${a.target}${a.port ? `:${a.port}` : ""}` : "a server left out of this catalog"}`;
      return dest ? <Link key={i} to={entityPath(dest.id)} title={dest.name}>{text}</Link> : <code key={i}>{text}</code>;
    }
    if (a.type === "call") return <span key={i}>call ruleset <code>{a.ruleset ?? "?"}</code></span>;
    if (a.type === "discard") return <span key={i}>discards it</span>;
    return <code key={i}>{a.module ?? a.type}</code>;
  });
  if (!items.length && rule.destination) {
    const dest = catalog.byId.get(destinationId(instance, rule.destination));
    if (dest) items.push(<Link key="d" to={entityPath(dest.id)} title={dest.name}>{dest.displayName ?? dest.name}</Link>);
  }
  if (!items.length) return <span className="muted">—</span>;
  return <>{items.map((x, i) => <span key={i}>{i > 0 && ", "}{x}</span>)}</>;
}
const writesText = (r: RsyslogRule) => (r.actions ?? []).filter((a) => a.type !== "stop" && !a.dead)
  .map((a) => (a.type === "dynafile" ? a.template : a.type === "file" ? a.path : a.type === "call" ? `call ${a.ruleset ?? ""}` : a.type === "forward" ? `forward ${a.target ?? ""}` : a.type))
  .join(", ");

/** The rules, in the order rsyslog runs them. */
function RulesTable({ catalog, instance, rules, csvName, writes, why }: {
  catalog: Catalog; instance: string; rules: RsyslogRule[]; csvName: string; writes: boolean; why: Map<number, string>;
}) {
  const several = new Set(rules.map((r) => r.ruleset)).size > 1;
  const columns: Column<RsyslogRule>[] = [
    { label: "No.", value: (r) => r.order, className: "checks-no" },
    ...(several ? [{ label: "Ruleset", value: (r: RsyslogRule) => r.ruleset || DEFAULT_RULESET, render: (r: RsyslogRule) => <code>{r.ruleset || DEFAULT_RULESET}</code> }] : []),
    { label: "Line", value: (r) => r.line },
    { label: "Filter", value: (r) => filterText(r.filter), render: (r) => <Filter rule={r} /> },
    ...(writes ? [{ label: "Writes to", value: writesText, render: (r: RsyslogRule) => <Writes catalog={catalog} instance={instance} rule={r} /> }] : []),
    { label: "Stop", value: (r) => (r.stop ? "Yes" : ""), render: (r) => (r.stop ? "Yes" : <span className="muted">No</span>) },
    { label: "Status", value: statusText, render: (r) => <RuleStatus rule={r} why={why.get(r.line)} /> },
  ];
  return (
    <DataTable
      rows={[...rules].sort((a, b) => a.order - b.order)}
      columns={columns}
      rowKey={(r) => `${r.order}:${r.line}`}
      csvName={csvName}
      label="Rules in the order rsyslog runs them"
      limit={500}
      className="mini-table rsyslog-cards"
      empty={<p className="muted">No rules.</p>}
    />
  );
}

interface NoteRow extends RsyslogNote { finding: boolean; dest?: Entity }

/** What the build found in the file (findings, also health checks) and noted about it. */
function NotesTable({ rows, csvName, showDest }: { rows: NoteRow[]; csvName: string; showDest: boolean }) {
  const columns: Column<NoteRow>[] = [
    { label: "Line", value: (r) => r.line ?? null },
    { label: "Kind", value: (r) => (r.finding ? "Finding" : "Note"), render: (r) => (r.finding ? <span className="status-label status-warning">Finding</span> : <span className="muted">Note</span>) },
    { label: "Check", value: (r) => noteTitle(r.check) },
    ...(showDest ? [{ label: "File it writes", value: (r: NoteRow) => r.dest?.displayName ?? "", render: (r: NoteRow) => (r.dest ? <Link to={entityPath(r.dest.id)}>{r.dest.displayName ?? r.dest.name}</Link> : <span className="muted">—</span>) }] : []),
    { label: "What it says", value: (r) => r.message, render: (r) => (
      <span className="small">
        {r.message}
        {!!r.examples?.length && <span className="muted"> For example: {r.examples.map((x, i) => <span key={i}>{i > 0 && ", "}<code>{x}</code></span>)}.</span>}
      </span>
    ) },
  ];
  return (
    <DataTable
      rows={rows}
      columns={columns}
      rowKey={(r) => `${r.check}:${r.line ?? ""}:${r.dest?.id ?? ""}:${r.message}`}
      csvName={csvName}
      label="Findings and notes"
      limit={200}
      className="mini-table rsyslog-cards"
      empty={<p className="muted">Nothing found or noted.</p>}
    />
  );
}

const HEALTH = new Set(Object.keys(CHECK_TITLES));
function noteRows(lint: RsyslogNote[], notes: RsyslogNote[], dest?: Entity): NoteRow[] {
  return [...lint.map((n) => ({ ...n, finding: HEALTH.has(n.check), dest })), ...notes.map((n) => ({ ...n, finding: false, dest }))];
}
const byLine = (a: NoteRow, b: NoteRow) => (a.line ?? 0) - (b.line ?? 0) || Number(b.finding) - Number(a.finding);

/** Why a rule is shadowed, from the finding on its line. */
function shadowReasons(rows: NoteRow[]): Map<number, string> {
  const out = new Map<number, string>();
  for (const r of rows) if (r.check === "rsyslogRuleShadowed" && r.line !== undefined) out.set(r.line, r.message);
  return out;
}

// --- the configuration -------------------------------------------------------------------------

/** An rsyslog configuration file: its listeners, its rules in order (with a message tester),
 * templates, settings, and what the build found in it. */
export function RsyslogConfigPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const config = useMemo(() => configOf(entity), [entity]);
  if (entity.type !== "rsyslogConfig") return null;
  const dests: Entity[] = [];
  catalog.eachEdgeOfType(entity.id, true, "contains", (_e, o) => { if (o?.type === "rsyslogDestination") dests.push(o); });
  const rows = [
    ...noteRows(config.lint, config.notes),
    ...dests.flatMap((d) => { const x = destinationOf(d); return noteRows(x.lint, x.notes, d); }),
  ];
  const seen = new Set<string>();
  const notes = rows.filter((r) => {
    const k = `${r.check}:${r.line}:${r.message}`;
    if (seen.has(k)) return false;
    seen.add(k);
    // The includes are named above the table.
    return !(r.check === "includeNotRead" && config.includes.length);
  }).sort(byLine);
  const globals = Object.entries(config.globals);
  const withAddress = config.listeners.some((l) => l.address);
  const listenerColumns: Column<(typeof config.listeners)[number]>[] = [
    { label: "Protocol", value: (l) => l.protocol.toUpperCase() },
    { label: "Port", value: (l) => l.port ?? "514" },
    ...(withAddress ? [{ label: "Address", value: (l: (typeof config.listeners)[number]) => l.address ?? "every address" }] : []),
    { label: "Ruleset", value: (l) => l.ruleset ?? "", render: (l) => (l.ruleset ? <code>{l.ruleset}</code> : <span className="muted">the default</span>) },
    { label: "Rate limit", value: (l) => (l.rateLimitBurst ? `${l.rateLimitBurst} per ${l.rateLimitInterval ?? "?"} s` : ""), render: (l) => (
      l.rateLimitBurst ? <>{Number(l.rateLimitBurst).toLocaleString()} messages per {l.rateLimitInterval ?? "?"} seconds</> : <span className="muted">none</span>
    ) },
    { label: "Line", value: (l) => l.line ?? null },
  ];
  const tplColumns: Column<(typeof config.templates)[number]>[] = [
    { label: "Name", value: (t) => t.name, render: (t) => {
      const d = catalog.byId.get(destinationId(entity.instance, `${config.path}#${t.name}`));
      return d ? <Link to={entityPath(d.id)}>{t.name}</Link> : <code>{t.name}</code>;
    } },
    { label: "Line", value: (t) => t.line ?? null },
    { label: "Text", value: (t) => t.text ?? "", render: (t) => (t.text ? <code className="rsyslog-code">{t.text.trimEnd()}</code> : <span className="muted">{t.kind ?? "—"}</span>) },
    { label: "Used", value: (t) => (t.disabled ? "Commented out" : t.used === false ? "No" : "Yes"), render: (t) => (
      t.disabled ? <span className="muted">Commented out</span> : t.used === false ? <span className="muted">Not by a rule here</span> : "Yes"
    ) },
  ];
  const csv = entity.name.replace(/[^A-Za-z0-9_.-]+/g, "_");
  return (
    <>
      <section aria-labelledby="rsy-listen-h">
        <h2 id="rsy-listen-h">Listeners <span className="muted small">({config.listeners.length})</span></h2>
        {config.listeners.length ? (
          <DataTable rows={config.listeners} columns={listenerColumns} rowKey={(l) => `${l.protocol}:${l.port}:${l.line}`} label="Listeners" className="mini-table rsyslog-cards" />
        ) : <p className="muted">This file opens no listener: it handles messages that listeners in other files pass on.</p>}
      </section>

      <section aria-labelledby="rsy-rules-h">
        <h2 id="rsy-rules-h">Rules, in the order rsyslog runs them <span className="muted small">({config.rules.length})</span></h2>
        <p className="muted small">
          rsyslog takes each message through the rules of the ruleset it arrives at, from the top: every rule whose filter
          matches writes it, and a rule with stop ends it there. Shadowed rules never get the messages they were written
          for; commented-out rules, and rules rsyslog turns off, are shown for reference and never run.
        </p>
        {config.includes.length > 0 && (
          <p className="notice small">
            This file includes other files ({config.includes.map((x, i) => <span key={x}>{i > 0 && ", "}<code>{x}</code></span>)}),
            which were not read: add them to the rsyslog files the build reads to see their rules.
          </p>
        )}
        <RulesTable catalog={catalog} instance={entity.instance} rules={config.rules} csvName={`${csv}-rules`} writes why={shadowReasons(notes)} />
        {config.unparsed > 0 && (
          <p className="muted small">
            {config.unparsed.toLocaleString()} {config.unparsed === 1 ? "statement was" : "statements were"} not recognised and left out
            {config.unparsedLines.length > 0 && <> (line{config.unparsedLines.length > 1 ? "s" : ""} {config.unparsedLines.slice(0, 10).join(", ")}{config.unparsedLines.length > 10 ? " …" : ""})</>}.
          </p>
        )}
      </section>

      <MessageTester key={entity.id} catalog={catalog} instance={entity.instance} config={config} others={otherTemplates(catalog, entity)} />

      <section aria-labelledby="rsy-tpl-h">
        <h2 id="rsy-tpl-h">Templates <span className="muted small">({config.templates.length})</span></h2>
        {config.templates.length ? (
          <DataTable rows={config.templates} columns={tplColumns} rowKey={(t) => `${t.name}:${t.line}`} label="Templates" csvName={`${csv}-templates`} className="mini-table rsyslog-cards" />
        ) : <p className="muted">No templates: rules write to fixed files or use rsyslog&apos;s built-in formats.</p>}
      </section>

      {globals.length > 0 && (
        <section aria-labelledby="rsy-globals-h">
          <h2 id="rsy-globals-h">Settings for the whole file</h2>
          <dl className="facts">
            {globals.map(([k, v]) => (
              <div className="fact-pair" key={k}>
                <dt><code>{k}</code></dt>
                <dd>{v}{config.globalLines[k] !== undefined && <span className="muted small"> (line {config.globalLines[k]})</span>}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      <section aria-labelledby="rsy-notes-h">
        <h2 id="rsy-notes-h">Findings and notes <span className="muted small">({notes.length})</span></h2>
        <p className="muted small">For the whole file, with the files each concerns. Findings are also health checks (Usage and health).</p>
        <NotesTable rows={notes} csvName={`${csv}-findings`} showDest />
      </section>
    </>
  );
}

// --- the tester ------------------------------------------------------------------------------

/** The templates of the other rsyslog files the build read on that machine: rsyslog finds
 * them too. */
function otherTemplates(catalog: Catalog, entity: Entity): RsyslogTemplate[] {
  return catalog.ofType("rsyslogConfig").filter((e) => e.instance === entity.instance && e.id !== entity.id)
    .flatMap((e) => configOf(e).templates.filter((t) => !t.disabled));
}

const FIELDS: { key: keyof TestMessage; label: string; prop: string; placeholder: string; hint?: string }[] = [
  { key: "hostname", label: "Host name in the message", prop: "hostname", placeholder: "web01.example.com", hint: "Empty: the sender's name, as rsyslog does when the message names no host." },
  { key: "fromhostIp", label: "Sender's address", prop: "fromhost-ip", placeholder: "192.0.2.10" },
  { key: "fromhost", label: "Sender's name", prop: "fromhost", placeholder: "web01.example.com", hint: "From a reverse lookup of the address; empty: the address." },
  { key: "programname", label: "Program", prop: "programname", placeholder: "sshd" },
];

/** "Try a message": runs one through the file's rules and shows where it goes. */
function MessageTester({ catalog, instance, config, others }: { catalog: Catalog; instance: string; config: RsyslogConfig; others: RsyslogTemplate[] }) {
  const id = useId();
  const rulesets = useMemo(() => rulesetsOf(config), [config]);
  const [msg, setMsg] = useState<TestMessage>({});
  const [ruleset, setRuleset] = useState(rulesets[0] ?? DEFAULT_RULESET);
  // Facility and severity matter only to rules that look at them (*.* takes every message).
  const pri = useMemo(() => usesPriority(config), [config]);
  const filled = (["hostname", "fromhostIp", "fromhost", "programname", "msg"] as const).some((k) => (msg[k] ?? "").trim());
  const result = useMemo(() => (filled ? evaluate(config, msg, { ruleset, templates: others }) : undefined), [config, msg, ruleset, filled, others]);
  const lowerCase = (config.globals.preserveCase ?? "").toLowerCase() === "off";
  // As rsyslog takes a message in: a line break (and a tab) as #012 (#011), unless the file turns it off.
  const lineBreakAs = escapesControlCharacters(config.globals) ? receivedText("\n.", config.globals).slice(0, -1) : undefined;
  const tabAs = receivedText("\t", config.globals);
  const edit = (k: keyof TestMessage, v: string) => setMsg((m) => ({ ...m, [k]: v }));
  // Ruleset names are the same whatever their case; a listener that names none feeds the default one.
  const via = (name: string) => config.listeners.filter((l) => (l.ruleset || DEFAULT_RULESET).toLowerCase() === name.toLowerCase())
    .map((l) => `${l.protocol.toUpperCase()} ${l.port ?? "514"}`).join(", ");
  return (
    <section aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`}>Try a message</h2>
      <p className="muted small">
        Fill in what you know of a message to see which rules take it and the files it would be written to (with today&apos;s
        date). The sender&apos;s name is its address when it has no name{lowerCase ? ", and it is lower-cased because preserveCase is off in this file" : ""}.
      </p>
      <form className="rsyslog-tester" onSubmit={(e) => e.preventDefault()}>
        {rulesets.length > 1 && (
          <label className="rsyslog-wide">
            <span>Arrives at ruleset</span>
            <select value={ruleset} onChange={(e) => setRuleset(e.target.value)}>
              {byLabel(rulesets, String).map((r) => <option key={r} value={r}>{r}{via(r) ? ` (${via(r)})` : ""}</option>)}
            </select>
          </label>
        )}
        {FIELDS.map((f) => (
          <label key={f.key}>
            <span>{f.label} <code className="muted small">{f.prop}</code></span>
            <input type="text" value={msg[f.key] ?? ""} placeholder={f.placeholder} autoComplete="off" spellCheck={false}
              aria-describedby={f.hint ? `${id}-${f.key}` : undefined} onChange={(e) => edit(f.key, e.target.value)} />
            {f.hint && <span className="muted small" id={`${id}-${f.key}`}>{f.hint}</span>}
          </label>
        ))}
        {pri && (
          <>
            <label>
              <span>Facility</span>
              <select value={msg.facility ?? "user"} onChange={(e) => edit("facility", e.target.value)}>
                {FACILITY_NAMES.map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
            </label>
            <label>
              <span>Severity</span>
              <select value={msg.severity ?? "notice"} onChange={(e) => edit("severity", e.target.value)}>
                {SEVERITY_NAMES.map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
            </label>
          </>
        )}
        <label className="rsyslog-wide">
          <span>Message text <code className="muted small">msg</code></span>
          <textarea rows={2} value={msg.msg ?? ""} placeholder='date=2026-12-14 time=09:05:00 devname="fw01" …' spellCheck={false}
            aria-describedby={lineBreakAs ? `${id}-msg` : undefined} onChange={(e) => edit("msg", e.target.value)} />
          {lineBreakAs && (
            <span className="muted small" id={`${id}-msg`}>
              As rsyslog takes it in, a line break counts as {lineBreakAs}{tabAs !== "\t" ? ` and a tab as ${tabAs}` : ""}
              {receivedText("a\n", config.globals) === "a" ? "; one at the end is dropped" : ""}.
            </span>
          )}
        </label>
      </form>
      <div aria-live="polite" className="rsyslog-result">
        {result && <TestResult catalog={catalog} instance={instance} result={result} />}
      </div>
    </section>
  );
}

/** What the tester found for one message (exported for tests). */
export function TestResult({ catalog, instance, result }: { catalog: Catalog; instance: string; result: Evaluation }) {
  const stop = result.stoppedBy;
  const n = result.matched.length;
  // Rules it could not check, reached before the stop: any of them may take the message first.
  const open = result.unknownBefore.length;
  const openText = `${open.toLocaleString()} ${open === 1 ? "rule" : "rules"} before ${stop ? "it" : "them"} could not be checked and may take it`;
  return (
    <>
      <p>
        <strong>
          {open > 0
            ? (n === 0 ? "None of the rules the tester can check takes this message." : `Of the rules the tester can check, ${n === 1 ? "1 takes" : `${n} take`} this message.`)
            : n === 0 ? "No rule takes this message: nothing here writes it."
            : `${n === 1 ? "1 rule takes" : `${n} rules take`} this message.`}
        </strong>{" "}
        {stop ? <>The rule on line {stop.rule.line} stops it: later rules never see it{open > 0 ? <>, but {openText} or stop it first</> : null}.</>
          : open > 0 ? <>{`${open.toLocaleString()} ${open === 1 ? "rule" : "rules"} could not be checked and may take or stop it.`}</>
          : <>No rule stops it, so rules of the same ruleset in files read after this one get it too.</>}
      </p>
      {result.matched.length > 0 && (
        <ol className="rsyslog-steps">
          {result.matched.map((s) => (
            <li key={`${s.rule.order}:${s.calledFrom ?? ""}`}>
              Line {s.rule.line}{s.calledFrom !== undefined && <span className="muted"> (ruleset {s.rule.ruleset}, called on line {s.calledFrom})</span>}: <Filter rule={s.rule} />
              {s.writes.length > 0 ? (
                <ul>
                  {s.writes.map((w, i) => {
                    const dest = w.destination ? catalog.byId.get(destinationId(instance, w.destination)) : undefined;
                    return (
                      <li key={i}>
                        {w.off ? <span className="muted">writes nothing: {w.off}</span>
                          : w.kind === "forward" || w.kind === "other" ? w.text : <>writes <code className="rsyslog-code">{w.path}</code></>}
                        {dest && <> (<Link to={entityPath(dest.id)}>{dest.displayName ?? dest.name}</Link>)</>}
                        {w.missing.length > 0 && <span className="muted small"> Not filled in: {w.missing.join("; ")}.</span>}
                        {(w.approximate ?? []).length > 0 && <span className="muted small"> Approximate: {w.approximate!.join("; ")}.</span>}
                      </li>
                    );
                  })}
                </ul>
              ) : !s.stops && <span className="muted"> (writes nothing itself)</span>}
              {s.stops && <> <strong>Stops here.</strong></>}
            </li>
          ))}
        </ol>
      )}
      {result.unknown.length > 0 && (
        <details>
          <summary className="small">{result.unknown.length.toLocaleString()} {result.unknown.length === 1 ? "rule" : "rules"} the tester cannot tell about, taken as not matching</summary>
          <ul className="small">
            {result.unknown.slice(0, 50).map((s) => <li key={s.rule.order}>Line {s.rule.line}: {s.why}</li>)}
          </ul>
        </details>
      )}
      {result.disabled > 0 && <p className="muted small">{result.disabled.toLocaleString()} commented-out {result.disabled === 1 ? "rule was" : "rules were"} skipped.</p>}
      {result.refused > 0 && <p className="muted small">{result.refused.toLocaleString()} {result.refused === 1 ? "rule rsyslog turns off was" : "rules rsyslog turns off were"} skipped.</p>}
    </>
  );
}

// --- a destination ---------------------------------------------------------------------------

const VERDICT: Record<HostVerdict, { text: string; cls: string }> = {
  right: { text: "Right", cls: "status-good" },
  wrong: { text: "Wrong folder", cls: "status-warning" },
  unset: { text: "Not set: the syslog server's name", cls: "status-warning" },
  fromEvent: { text: "From the events", cls: "status-good" },
  unknown: { text: "Cannot tell", cls: "status-unknown" },
};

/** The path, folder by folder, with the folder named after the sender marked. */
function MarkedPath({ d }: { d: RsyslogDestination }) {
  const segs = pathSegments(d.pathParts);
  if (!segs.length) return <code className="rsyslog-code">{d.pathTemplate ?? "—"}</code>;
  return (
    <code className="rsyslog-code rsyslog-path">
      {segs.map((s, i) => (
        <span key={i}>/{s.host ? <mark title={`Folder ${i + 1}: the sender's name`}>{s.text}</mark> : s.text}</span>
      ))}
    </code>
  );
}

/** A file (or forward target) an rsyslog configuration writes to: its path, the rules that
 * send messages there, and the Splunk inputs that read it. */
export function RsyslogDestinationPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const d = useMemo(() => destinationOf(entity), [entity]);
  if (entity.type !== "rsyslogDestination") return null;
  let config: Entity | undefined;
  catalog.eachEdgeOfType(entity.id, false, "contains", (_e, o) => { if (o?.type === "rsyslogConfig") config = o; });
  const inputs: Entity[] = [];
  catalog.eachEdgeOfType(entity.id, true, "feeds", (_e, o) => { if (o?.type === "input") inputs.push(o); });
  const fromEvent = hostFromEvent(catalog.ofType("sourcetype"));
  const notes = [...noteRows(d.lint, d.notes)].sort(byLine);
  const forward = d.kind === "forward";
  const hostDyn = d.dynamic.some((p) => ["hostname", "source", "fromhost", "fromhost-ip"].includes(p.toLowerCase()));
  const inName = !d.hostSegment && d.pathParts.some((p) => p.host);
  // With the name inside a file or folder name, no folder is the right one.
  const verdictText = (v: HostVerdict) => (v === "wrong" && inName ? "Does not take the name" : VERDICT[v].text);
  const several = catalog.bundle.instances.length > 1;
  type InputRow = { e: Entity; verdict: HostVerdict; setting: string };
  const rows: InputRow[] = inputs.map((e) => ({ e, ...hostVerdict(e, d, fromEvent) }));
  const inputColumns: Column<InputRow>[] = [
    { label: "Input", value: (r) => r.e.displayName ?? r.e.name, render: (r) => (
      <><Link to={entityPath(r.e.id)}>{r.e.displayName ?? r.e.name}</Link>{several && <span className="muted small"> on {stackName(catalog, r.e.instance)}</span>}</>
    ) },
    { label: "Sourcetype", value: (r) => String((r.e.properties as { sourcetype?: unknown } | undefined)?.sourcetype ?? "") },
    { label: "Host setting", value: (r) => r.setting, render: (r) => (r.setting === "neither" ? <span className="muted">neither</span> : <code>{r.setting}</code>) },
    ...(d.hostSegment ? [{ label: "Should be", value: () => `host_segment = ${d.hostSegment}`, render: () => <code>host_segment = {d.hostSegment}</code> }]
      : inName ? [{ label: "Should be", value: () => "a host_regex taking the name", render: () => <>a <code>host_regex</code> taking the name</> }] : []),
    { label: "Host in Splunk", value: (r) => verdictText(r.verdict), render: (r) => (
      <span className={`status-label ${VERDICT[r.verdict].cls}`} title={r.verdict === "fromEvent" ? "Its sourcetype takes the host from each event, whatever the input sets." : undefined}>{verdictText(r.verdict)}</span>
    ) },
  ];
  return (
    <>
      <section aria-labelledby="rsy-where-h">
        <h2 id="rsy-where-h">{forward ? "Where it sends" : "Where it writes"}</h2>
        <dl className="facts">
          {forward ? (
            <div className="fact-pair">
              <dt>Sends to</dt>
              <dd>{(d.protocol ?? "udp").toUpperCase()} {d.target ? <code>{d.target}{d.port ? `:${d.port}` : ""}</code> : <span className="muted">a server left out of this catalog</span>}</dd>
            </div>
          ) : (
            <>
              <div className="fact-pair">
                <dt>Path</dt>
                <dd>
                  <MarkedPath d={d} />
                  <div className="muted small">
                    {d.templateMissing ? <>rsyslog writes nothing here: the rules that would write these files use a template it does not find (defined nowhere, or only further down), so it turns those actions off.</>
                      : d.hostSegment ? <>Folder {d.hostSegment}, marked, is named after the sender ({d.hostProperty ?? "its host name"}): an input reading these files needs <code>host_segment = {d.hostSegment}</code>.</>
                      : hostDyn ? <>The sender&apos;s name is part of a file or folder name, not a folder of its own: an input needs a <code>host_regex</code> whose first group is that name.</>
                      : d.kind === "dynafile" || d.kind === "file" ? <>No folder is named after the sender: Splunk&apos;s host is the syslog server&apos;s name unless the sourcetype takes it from the events.</> : null}
                  </div>
                </dd>
              </div>
              {d.globPath && <div className="fact-pair"><dt>Every file it writes</dt><dd><code className="rsyslog-code">{d.globPath}</code></dd></div>}
              {d.directory && <div className="fact-pair"><dt>Folder</dt><dd><code className="rsyslog-code">{d.directory}</code></dd></div>}
              {d.template && <div className="fact-pair"><dt>Template</dt><dd><code>{d.template}</code></dd></div>}
            </>
          )}
          <div className="fact-pair">
            <dt>Configuration</dt>
            <dd>{config ? <Link to={entityPath(config.id)}>{config.name}</Link> : <code>{d.config ?? "—"}</code>}</dd>
          </div>
          {d.catchAll && <div className="fact-pair"><dt>Catch-all</dt><dd>Yes: it gets every message no earlier rule stopped.</dd></div>}
        </dl>
      </section>

      <section aria-labelledby="rsy-drules-h">
        <h2 id="rsy-drules-h">Rules that write here <span className="muted small">({d.rules.length})</span></h2>
        <RulesTable catalog={catalog} instance={entity.instance} rules={d.rules} csvName={`${(entity.displayName ?? entity.name).replace(/[^A-Za-z0-9_.-]+/g, "_")}-rules`} writes={false} why={shadowReasons(notes)} />
      </section>

      {!forward && (
        <section aria-labelledby="rsy-inputs-h">
          <h2 id="rsy-inputs-h">Splunk inputs reading these files <span className="muted small">({rows.length})</span></h2>
          {rows.length ? (
            <>
              <p className="muted small">
                Monitor inputs whose path takes in these files. Each should give the events the sender&apos;s name as host: with
                host_segment set to the marked folder, a host_regex that captures it, or a sourcetype that takes the host from the events.
              </p>
              <DataTable rows={rows} columns={inputColumns} rowKey={(r) => r.e.id} label="Splunk inputs reading these files" className="mini-table rsyslog-cards" />
            </>
          ) : (
            <p className="muted">
              {d.templateMissing ? "No input reads these files, and rsyslog writes none of them."
                : d.catchAll ? "No input reads these files: they are kept on the syslog server and not sent to Splunk, which is normal for a catch-all."
                : d.remote === false ? "No monitor input in the catalog reads these files. They hold the syslog server's own messages (no listener feeds the rules that write them), so this is not a gap in what devices send."
                : "No monitor input in the catalog reads these files, so they are not indexed."}
            </p>
          )}
        </section>
      )}

      <section aria-labelledby="rsy-dnotes-h">
        <h2 id="rsy-dnotes-h">Findings and notes <span className="muted small">({notes.length})</span></h2>
        <NotesTable rows={notes} csvName={`${(entity.displayName ?? entity.name).replace(/[^A-Za-z0-9_.-]+/g, "_")}-findings`} showDest={false} />
      </section>
    </>
  );
}
