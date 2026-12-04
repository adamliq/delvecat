import { useMemo } from "react";
import { DataTable, type Column } from "./DataTable";
import { useCatalog } from "../lib/CatalogContext";
import { DEFAULT_PARTS, PART_GROUPS } from "../lib/splunkBuild";

interface Row {
  /** Place in the Build page's list: the same whatever is filtered or sorted. */
  no: number;
  id: string;
  label: string;
  group: string;
  how: string;
  needs: string;
  byDefault: boolean;
  status: string;
  objects: number;
  note: string;
}

const RANK: Record<string, number> = { failed: 4, partial: 3, skipped: 2, ok: 1 };
const STATUS_TEXT: Record<string, string> = { ok: "Read", partial: "Partly read", skipped: "Skipped", failed: "Failed" };

/** The reports of one part: splunk.<part> for Splunk's own parts, <product>.<step> for a
 * product's. */
export function partReports<T extends { connector: string }>(reports: T[], id: string): T[] {
  return reports.filter((r) => r.connector === `splunk.${id}` || r.connector.startsWith(`${id}.`));
}

/** Every part a build can collect, as the Build page lists them, numbered, with how each
 * went in this catalog's build. */
export function BuildPartsLibrary({ q }: { q: string }) {
  const { catalog } = useCatalog();
  const rows: Row[] = useMemo(() => {
    const reports = (catalog.bundle.ingestionReport ?? []) as { connector: string; status: string; counts?: { entities?: number }; message?: string }[];
    const labels = new Map(PART_GROUPS.flatMap((g) => g.parts.map((p) => [p.id, p.label] as const)));
    let no = 0;
    return PART_GROUPS.flatMap((g) => g.parts.map((p): Row => {
      const own = partReports(reports, p.id);
      // One status when its steps agree; partly read when some were read and some were not.
      const kinds = new Set(own.map((r) => r.status));
      const worst = kinds.size <= 1 ? [...kinds][0] ?? ""
        : kinds.has("ok") || kinds.has("partial") ? "partial"
        : own.reduce<string>((w, r) => ((RANK[r.status] ?? 0) > (RANK[w] ?? 0) ? r.status : w), "");
      const notes = [...new Set(own.filter((r) => r.status !== "ok" && r.message).map((r) => r.message as string))];
      return {
        no: ++no,
        id: p.id,
        label: p.label,
        group: g.name,
        how: [p.searches ? "Runs searches" : "Reads configuration over REST", p.slow ? "slow on a large Splunk" : ""].filter(Boolean).join("; "),
        needs: (p.needs ?? []).map((n) => labels.get(n) ?? n).join(", "),
        byDefault: DEFAULT_PARTS.includes(p.id),
        status: worst,
        objects: own.reduce((n, r) => n + (r.counts?.entities ?? 0), 0),
        note: notes.slice(0, 3).join("; ") + (notes.length > 3 ? ` (and ${notes.length - 3} more)` : ""),
      };
    }));
  }, [catalog]);

  const text = q.trim().toLowerCase().replace(/^#/, "");
  const shown = /^\d+$/.test(text)
    ? rows.filter((r) => String(r.no) === text)
    : rows.filter((r) => !text || [r.id, r.label, r.group, r.how, r.needs, r.note, STATUS_TEXT[r.status] ?? ""].join("\n").toLowerCase().includes(text));
  const read = rows.filter((r) => r.status === "ok" || r.status === "partial").length;

  const columns: Column<Row>[] = [
    { label: "No.", value: (r) => r.no, className: "checks-no" },
    { label: "Part", value: (r) => r.label, render: (r) => <><strong>{r.label}</strong><div className="muted small"><code>{r.id}</code></div></> },
    { label: "Build page group", value: (r) => r.group },
    { label: "How it collects", value: (r) => r.how, render: (r) => <span className="small">{r.how}</span> },
    { label: "Needs", value: (r) => r.needs, render: (r) => r.needs ? <span className="small">{r.needs} (selected with it)</span> : <span className="muted">—</span> },
    { label: "Selected by default", value: (r) => (r.byDefault ? "Yes" : "No") },
    { label: "In this catalog", value: (r) => (RANK[r.status] ?? 0) * 1e7 + r.objects, render: (r) => r.status ? (
      <span className={r.status === "failed" ? "status-critical" : undefined}>
        {STATUS_TEXT[r.status] ?? r.status}{r.objects ? `: ${r.objects.toLocaleString()} object${r.objects === 1 ? "" : "s"}` : ""}
        {r.note && <div className="muted small">{r.note}</div>}
      </span>
    ) : <span className="muted">Not in this build</span> },
  ];

  return (
    <section aria-labelledby="parts-h" className="stack">
      <div>
        <h2 id="parts-h">Build parts <span className="muted small">({rows.length.toLocaleString()})</span></h2>
        <p className="muted small">
          Everything a build can collect from Splunk, as the Build page lists it (in its order), and how each part went in the
          build of this catalog: {read.toLocaleString()} of {rows.length.toLocaleString()} were read. A part reads configuration over
          Splunk&apos;s REST API, or runs searches (within the build&apos;s search time limit). Read-only throughout.
        </p>
      </div>
      <DataTable
        className="mini-table checks-table"
        rows={shown}
        columns={columns}
        rowKey={(r) => r.id}
        limit={200}
        csvName="delvecat-test-library-parts.csv"
        empty={<p className="muted">No part matches “{q}”.</p>}
      />
    </section>
  );
}
