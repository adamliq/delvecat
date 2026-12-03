import { useId, useMemo, useState, type FormEvent } from "react";
import {
  ENRICHABLE,
  MAX_NOTE,
  MAX_PATTERN,
  MAX_VALUE,
  VALUE_FIELDS,
  VALUE_LABEL,
  validate,
  type Enrichment,
  type EnrichmentInput,
  type ValueField,
} from "../lib/enrichment";
import { typeLabel } from "../lib/labels";

const HINT: Record<ValueField, string> = {
  vendor: "e.g. Palo Alto Networks",
  product: "e.g. PA-5400 firewall",
  systemId: "e.g. the CMDB or asset id",
  owner: "A team or person name, not an email address",
};

/**
 * Enter or change one entry. With ``fixed`` the object is set (an object page): only the
 * values change. Values already in use are offered as suggestions so the same vendor is
 * spelled the same way everywhere.
 */
export function EnrichmentForm({
  initial,
  fixed,
  stacks,
  suggestions,
  onSave,
  onCancel,
}: {
  initial: EnrichmentInput;
  fixed?: boolean;
  stacks: string[];
  suggestions: Record<ValueField, string[]>;
  onSave: (e: EnrichmentInput) => Promise<unknown>;
  onCancel: () => void;
}) {
  const id = useId();
  const [draft, setDraft] = useState<EnrichmentInput>(initial);
  const [problems, setProblems] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const edit = (patch: Partial<EnrichmentInput>) => setDraft((d) => ({ ...d, ...patch }));
  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    const found = validate(draft);
    setProblems(found);
    if (found.length) return;
    setSaving(true);
    try {
      await onSave(draft);
    } catch (e) {
      setProblems([(e as Error).message]);
    } finally {
      setSaving(false);
    }
  };
  const many = /[*?]/.test(draft.pattern);
  return (
    <form className="enrich-form" onSubmit={submit} aria-label={fixed ? "Vendor, product, system and owner" : "Entry"}>
      {!fixed && (
        <div className="enrich-target">
          <label>
            Kind of object
            <select value={draft.type} onChange={(e) => edit({ type: e.target.value as EnrichmentInput["type"] })}>
              {ENRICHABLE.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}
            </select>
          </label>
          <label>
            Stack
            <select value={draft.instance ?? ""} onChange={(e) => edit({ instance: e.target.value || undefined })}>
              <option value="">Every stack</option>
              {stacks.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <label className="enrich-pattern">
            Name, or a pattern with * and ?
            <input type="text" value={draft.pattern} maxLength={MAX_PATTERN} required spellCheck={false}
              placeholder="web01, or web-* for many" onChange={(e) => edit({ pattern: e.target.value })} />
            <span className="muted small">{many ? "A rule: applies to every matching object without a value of its own." : "One object (name matched ignoring case)."}</span>
          </label>
        </div>
      )}
      <div className="enrich-values">
        {VALUE_FIELDS.map((f) => (
          <label key={f}>
            {VALUE_LABEL[f]}
            <input type="text" value={draft[f] ?? ""} maxLength={MAX_VALUE} placeholder={HINT[f]} list={`${id}-${f}`}
              autoComplete="off" onChange={(e) => edit({ [f]: e.target.value })} />
            <datalist id={`${id}-${f}`}>{suggestions[f].map((v) => <option key={v} value={v} />)}</datalist>
          </label>
        ))}
        <label className="enrich-note">
          Note <span className="muted small">(optional)</span>
          <input type="text" value={draft.note ?? ""} maxLength={MAX_NOTE} onChange={(e) => edit({ note: e.target.value })} />
        </label>
      </div>
      {problems.length > 0 && (
        <ul className="error enrich-problems" role="alert">{problems.map((p) => <li key={p}>{p}</li>)}</ul>
      )}
      <div className="enrich-actions">
        <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? "Saving…" : "Save"}</button>
        <button type="button" className="btn" onClick={onCancel} disabled={saving}>Cancel</button>
      </div>
    </form>
  );
}

/** Values already entered, for suggestions. */
export function useSuggestions(entries: Enrichment[]): Record<ValueField, string[]> {
  return useMemo(() => {
    const out = { vendor: new Set<string>(), product: new Set<string>(), systemId: new Set<string>(), owner: new Set<string>() };
    for (const e of entries) for (const f of VALUE_FIELDS) if (e[f]) out[f].add(e[f]!);
    const sorted = (s: Set<string>) => [...s].sort((a, b) => a.localeCompare(b));
    return { vendor: sorted(out.vendor), product: sorted(out.product), systemId: sorted(out.systemId), owner: sorted(out.owner) };
  }, [entries]);
}
