/**
 * The vendor, product, system ID and owner entries, loaded once and shared by every page
 * that shows them; saving or removing one updates them all.
 */
import { useCallback, useEffect, useSyncExternalStore } from "react";
import { enrichmentStore, type Enrichment, type EnrichmentInput, type EnrichmentStore } from "./enrichment";

interface State {
  entries: Enrichment[];
  loaded: boolean;
  error?: string;
  canWrite: boolean;
}

let store: EnrichmentStore | undefined;
let state: State = { entries: [], loaded: false, canWrite: false };
let loading: Promise<void> | undefined;
const listeners = new Set<() => void>();

function set(next: Partial<State>) {
  state = { ...state, ...next };
  for (const l of listeners) l();
}

function getStore(): EnrichmentStore {
  return (store ??= enrichmentStore());
}

async function load(): Promise<void> {
  const s = getStore();
  try {
    const [entries, canWrite] = await Promise.all([s.list(), s.canWrite().catch(() => false)]);
    set({ entries, canWrite, loaded: true, error: undefined });
  } catch (e) {
    set({ loaded: true, error: (e as Error).message });
  }
}

export function useEnrichment() {
  const snap = useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
  useEffect(() => {
    loading ??= load();
  }, []);
  const save = useCallback(async (e: EnrichmentInput) => {
    const entry = await getStore().save(e);
    set({ entries: [...state.entries.filter((x) => x._key !== entry._key), entry] });
    return entry;
  }, []);
  const remove = useCallback(async (key: string) => {
    await getStore().remove(key);
    set({ entries: state.entries.filter((x) => x._key !== key) });
  }, []);
  const reload = useCallback(() => (loading = load()), []);
  return { ...snap, where: getStore().where, save, remove, reload };
}

/** For tests: forget what was loaded. */
export function resetEnrichment(s?: EnrichmentStore) {
  store = s;
  state = { entries: [], loaded: false, canWrite: false };
  loading = undefined;
}
