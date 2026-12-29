import { useMemo, useState } from "react";
import { DataTable, type Column } from "./DataTable";
import { NoMatches } from "./NoMatches";
import { useCatalog } from "../lib/CatalogContext";
import { typeLabel } from "../lib/labels";
import { DEFAULT_PARTS, PART_GROUPS } from "../lib/splunkBuild";
import type { EntityType } from "../generated/catalog";
import manifest from "../generated/buildParts.json";

/** One request a part makes: a REST endpoint it reads, a search it runs, or a local file
 * it reads (the rsyslog part, on the search head itself). */
export interface Step {
  kind: "rest" | "search" | "file";
  /** The endpoint (owner, app and object names as {owner}, {app}, {name}), the search's
   * name, or the file's path. */
  name: string;
  spl?: string;
  earliest?: string;
  latest?: string;
  download?: boolean;
  /** A write, named (only the IP allow list part's token: POST makes it, DELETE removes it). */
  method?: "POST" | "DELETE";
}
interface PartMade {
  steps: Step[];
  objects: string[];
  links: string[];
  measures: string[];
  instanceFacts: string[];
}
const ORDINALS = ["", "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth"];

/** What each part reads and makes, worked out by the ingestion from its test fixtures
 * (delvecat_ingest.parts_manifest). */
const MADE = (manifest as unknown as { parts: Record<string, PartMade> }).parts;

interface Report { connector: string; status: string; counts?: { entities?: number }; message?: string }
interface Result { status: string; objects: number; note: string }

const RANK: Record<string, number> = { failed: 4, partial: 3, skipped: 2, ok: 1 };
const STATUS_TEXT: Record<string, string> = { ok: "Read", partial: "Partly read", skipped: "Skipped", failed: "Failed" };

/** The reports of one part: splunk.<part> for Splunk's own parts, <product>.<step> for a
 * product's. */
export function partReports<T extends { connector: string }>(reports: T[], id: string): T[] {
  return reports.filter((r) => r.connector === `splunk.${id}` || r.connector.startsWith(`${id}.`));
}

/** How a part went: one status when its steps agree, partly read when some were read and
 * some were not. */
function partResult(own: Report[]): Result {
  const kinds = new Set(own.map((r) => r.status));
  const status = kinds.size <= 1 ? [...kinds][0] ?? ""
    : kinds.has("ok") || kinds.has("partial") ? "partial"
    : own.reduce<string>((w, r) => ((RANK[r.status] ?? 0) > (RANK[w] ?? 0) ? r.status : w), "");
  const notes = [...new Set(own.filter((r) => r.status !== "ok" && r.message).map((r) => r.message as string))];
  return {
    status,
    objects: own.reduce((n, r) => n + (r.counts?.entities ?? 0), 0),
    note: notes.slice(0, 3).join("; ") + (notes.length > 3 ? ` (and ${notes.length - 3} more)` : ""),
  };
}

/** The words of a step a report message would name: a search's name, or an endpoint's
 * last fixed segments (configs/conf-props). */
export function stepWords(step: Step): string {
  if (step.kind === "search") return step.name.split("/")[0];
  return step.name.split("/").filter((s) => s && !s.startsWith("{")).slice(-2).join("/");
}

/** How one step went: what a report not read says about it, otherwise its part's result. */
export function stepResult(step: Step, own: Report[], part: Result): Result {
  const words = stepWords(step).toLowerCase();
  const hit = own.find((r) => r.status !== "ok" && words && (r.message ?? "").toLowerCase().includes(words));
  if (hit) return { status: hit.status, objects: 0, note: hit.message ?? "" };
  if (!part.status) return part;
  return { status: part.status === "failed" ? "failed" : "ok", objects: 0, note: part.status === "failed" ? part.note : "" };
}

const typeName = (t: string) => typeLabel(t as EntityType);
const linkText = (l: string) => { const [a, rel, b] = l.split(" "); return `${typeName(a)} ${rel} ${typeName(b)}`; };
function makesText(m: PartMade | undefined): string {
  if (!m) return "";
  return [
    m.objects.length ? `Objects: ${m.objects.map(typeName).join(", ")}` : "",
    m.links.length ? `Relationships: ${m.links.map(linkText).join(", ")}` : "",
    m.measures.length ? `Usage and health: ${m.measures.join(", ")}` : "",
    m.instanceFacts.length ? "Facts about the Splunk instance" : "",
  ].filter(Boolean).join(". ");
}

function Makes({ m }: { m: PartMade | undefined }) {
  if (!m || !(m.objects.length + m.links.length + m.measures.length + m.instanceFacts.length)) return <span className="muted">—</span>;
  return (
    <div className="small">
      {m.objects.length > 0 && <div><strong>Objects:</strong> {m.objects.map(typeName).join(", ")}</div>}
      {m.links.length > 0 && <div><strong>Relationships:</strong> {m.links.map(linkText).join("; ")}</div>}
      {m.measures.length > 0 && <div><strong>Usage and health:</strong> {m.measures.join("; ")}</div>}
      {m.instanceFacts.length > 0 && <div>Facts about the Splunk instance (version, roles…)</div>}
    </div>
  );
}

/** What ResultCell shows, as text for the CSV. Exported for tests. */
export function resultText(r: Result): string {
  if (!r.status) return "Not in this build";
  const objects = r.objects ? `: ${r.objects.toLocaleString()} object${r.objects === 1 ? "" : "s"}` : "";
  return `${STATUS_TEXT[r.status] ?? r.status}${objects}${r.note ? ` (${r.note})` : ""}`;
}

function ResultCell({ r }: { r: Result }) {
  if (!r.status) return <span className="muted">Not in this build</span>;
  return (
    <span className={r.status === "failed" ? "status-critical" : undefined}>
      {STATUS_TEXT[r.status] ?? r.status}{r.objects ? `: ${r.objects.toLocaleString()} object${r.objects === 1 ? "" : "s"}` : ""}
      {r.note && <div className="muted small">{r.note}</div>}
    </span>
  );
}

function StepCell({ s }: { s: Step }) {
  return (
    <div>
      {s.method && <><strong className="small">{s.method}</strong>{" "}</>}<Path name={s.name} />
      {s.spl && (
        <details className="step-spl">
          <summary className="small">SPL{s.earliest ? `, ${s.earliest} to ${s.latest ?? "now"}` : ""}</summary>
          <pre><code>{s.spl}</code></pre>
        </details>
      )}
    </div>
  );
}

interface PartRow {
  no: number;
  id: string;
  label: string;
  group: string;
  how: string;
  needs: string;
  byDefault: boolean;
  made?: PartMade;
  result: Result;
  own: Report[];
}
interface StepRow { no: string; order: number; part: PartRow; step: Step; result: Result }

/** A path that wraps only after its slashes. */
const Path = ({ name }: { name: string }) => (
  <code className="step-name">{name.split("/").map((seg, i) => <span key={i}>{i > 0 && <>/<wbr /></>}{seg}</span>)}</code>
);

const KIND_TEXT: Record<Step["kind"], string> = { rest: "REST", search: "Search", file: "File" };
const kindText = (s: Step) => (s.kind === "rest" && s.download ? "Download" : KIND_TEXT[s.kind] ?? s.kind);
const stepText = (s: Step) => `${KIND_TEXT[s.kind] ?? s.kind} ${s.method ? `${s.method} ` : ""}${s.name}${s.spl ? ` | ${s.spl}` : ""}`;

/** Every part a build can collect, as the Build page lists them, numbered: each REST
 * endpoint and search it makes, what it makes from them, and how it went in this
 * catalog's build. */
export function BuildPartsLibrary({ q, onClear }: { q: string; onClear?: () => void }) {
  const { catalog } = useCatalog();
  const [view, setView] = useState<"steps" | "parts">("steps");
  const parts: PartRow[] = useMemo(() => {
    const reports = (catalog.bundle.ingestionReport ?? []) as Report[];
    const labels = new Map(PART_GROUPS.flatMap((g) => g.parts.map((p) => [p.id, p.label] as const)));
    let no = 0;
    return PART_GROUPS.flatMap((g) => g.parts.map((p): PartRow => {
      const own = partReports(reports, p.id);
      return {
        no: ++no,
        id: p.id,
        label: p.label,
        group: g.name,
        how: [p.files ? "Reads a local file" : p.searches ? "Runs searches" : "Reads configuration over REST", p.slow ? "slow on a large Splunk" : ""].filter(Boolean).join("; "),
        needs: (p.needs ?? []).map((n) => labels.get(n) ?? n).join(", "),
        byDefault: DEFAULT_PARTS.includes(p.id),
        made: MADE[p.id],
        result: partResult(own),
        own,
      };
    }));
  }, [catalog]);
  const steps: StepRow[] = useMemo(() => parts.flatMap((p) => (p.made?.steps ?? []).map((s, i): StepRow => ({
    no: `${p.no}.${i + 1}`,
    order: p.no * 1000 + i + 1,
    part: p,
    step: s,
    result: stepResult(s, p.own, p.result),
  }))), [parts]);

  const text = q.trim().toLowerCase().replace(/^#/, "");
  const byNumber = /^\d+(\.\d+)?$/.test(text);
  const partHay = (p: PartRow) => [p.id, p.label, p.group, p.how, p.needs, p.result.note, STATUS_TEXT[p.result.status] ?? "", makesText(p.made)].join("\n").toLowerCase();
  const shownParts = byNumber ? parts.filter((p) => String(p.no) === text.split(".")[0])
    : parts.filter((p) => !text || partHay(p).includes(text) || (p.made?.steps ?? []).some((s) => stepText(s).toLowerCase().includes(text)));
  const shownSteps = byNumber ? steps.filter((s) => s.no === text || (!text.includes(".") && String(s.part.no) === text))
    : steps.filter((s) => !text || stepText(s.step).toLowerCase().includes(text) || partHay(s.part).includes(text));

  const read = parts.filter((p) => p.result.status === "ok" || p.result.status === "partial").length;
  // The IP allow list part makes a short-lived token and removes it: those steps write, so
  // they are not counted among the endpoints read, and the intro says so.
  const writes = steps.filter((s) => s.step.method);
  const nRest = steps.filter((s) => s.step.kind === "rest" && !s.step.method).length;
  const nFiles = steps.filter((s) => s.step.kind === "file").length;
  const nSearches = steps.length - nRest - nFiles - writes.length;
  // The example of a step number is one this library has (a later step, when a part has one).
  const example = steps.find((s) => !s.no.endsWith(".1")) ?? steps[0];
  const nth = example ? Number(example.no.split(".")[1]) : 0;

  const partColumns: Column<PartRow>[] = [
    { label: "No.", value: (r) => r.no, className: "checks-no" },
    { label: "Part", value: (r) => r.label, render: (r) => <><strong>{r.label}</strong><div className="muted small"><code>{r.id}</code> · {r.group}</div></> },
    { label: "How it collects", value: (r) => r.how, render: (r) => <span className="small">{r.how}</span> },
    { label: "Steps", value: (r) => (r.made?.steps ?? []).map((s) => s.name).join("; "), render: (r) => (
      <ul className="step-list small">{(r.made?.steps ?? []).map((s) => <li key={s.kind + s.name}><span className={`step-kind step-${s.kind}`}>{KIND_TEXT[s.kind] ?? s.kind}</span> <Path name={s.name} /></li>)}</ul>
    ) },
    { label: "What it makes", value: (r) => makesText(r.made), render: (r) => <Makes m={r.made} /> },
    { label: "Needs", value: (r) => r.needs, render: (r) => r.needs ? <span className="small">{r.needs} (selected with it)</span> : <span className="muted">—</span> },
    { label: "Selected by default", value: (r) => (r.byDefault ? "Yes" : "No") },
    { label: "In this catalog", value: (r) => (RANK[r.result.status] ?? 0) * 1e7 + r.result.objects, csv: (r) => resultText(r.result), render: (r) => <ResultCell r={r.result} /> },
  ];
  const stepColumns: Column<StepRow>[] = [
    { label: "No.", value: (r) => r.order, csv: (r) => r.no, render: (r) => r.no, className: "checks-no" },
    { label: "Part", value: (r) => r.part.no, csv: (r) => r.part.label, render: (r) => <><strong>{r.part.label}</strong><div className="muted small"><code>{r.part.id}</code> · {r.part.group}</div></> },
    { label: "Kind", value: (r) => (r.step.kind === "rest" && !r.step.download ? "REST endpoint" : kindText(r.step)), render: (r) => (
      <span className={`step-kind step-${r.step.kind}`}>{kindText(r.step)}</span>
    ) },
    { label: "Reads", value: (r) => stepText(r.step), render: (r) => <StepCell s={r.step} /> },
    { label: "In this catalog", value: (r) => (RANK[r.result.status] ?? 0), csv: (r) => resultText(r.result), render: (r) => <ResultCell r={r.result} /> },
  ];

  return (
    <section aria-labelledby="parts-h" className="stack">
      <div>
        <h2 id="parts-h">Build parts <span className="muted small">({parts.length.toLocaleString()} parts, {steps.length.toLocaleString()} steps)</span></h2>
        <p className="muted small">
          Everything a build can collect from Splunk, as the Build page lists it (in its order), step by step: each of the{" "}
          {nRest.toLocaleString()} REST endpoints read, {nSearches.toLocaleString()} searches run (with their SPL and time range)
          and {nFiles.toLocaleString()} local {nFiles === 1 ? "file" : "files"} read, and how it went in the build of this catalog ({read.toLocaleString()} of{" "}
          {parts.length.toLocaleString()} parts were read). What each part makes from them is under Each part.
          {example && <> Step {example.no} is part {example.part.no}&apos;s {ORDINALS[nth] ? `${ORDINALS[nth]} step` : `step ${nth}`}; type it in Contains to find it.</>}
          {" "}In endpoints, <code>{"{owner}"}</code> and <code>{"{app}"}</code> stand for every user and app and <code>{"{name}"}</code> for
          each object named.{" "}
          {writes.length
            ? <>Read-only, except {writes.length === 1 ? "the step" : `the ${writes.length} steps`} marked{" "}
              {[...new Set(writes.map((s) => s.step.method))].join(" or ")} ({writes.map((s) => s.no).join(", ")}, in part {[...new Set(writes.map((s) => s.part.no))].join(", ")}),
              {" "}which make a short-lived token and remove it.</>
            : <>Read-only throughout.</>}
        </p>
        <div className="seg" role="group" aria-label="Show">
          <button type="button" aria-pressed={view === "steps"} className={view === "steps" ? "active" : ""} onClick={() => setView("steps")}>Each step</button>
          <button type="button" aria-pressed={view === "parts"} className={view === "parts" ? "active" : ""} onClick={() => setView("parts")}>Each part</button>
        </div>
      </div>
      {view === "steps" ? (
        <DataTable
          className="mini-table build-steps-table"
          rows={shownSteps}
          columns={stepColumns}
          rowKey={(r) => r.no}
          limit={300}
          csvName="delvecat-build-steps.csv"
          empty={<NoMatches onClear={onClear}>No step matches “{q}”.</NoMatches>}
        />
      ) : (
        <DataTable
          className="mini-table build-parts-table"
          rows={shownParts}
          columns={partColumns}
          rowKey={(r) => r.id}
          limit={200}
          csvName="delvecat-build-parts.csv"
          empty={<NoMatches onClear={onClear}>No part matches “{q}”.</NoMatches>}
        />
      )}
    </section>
  );
}
