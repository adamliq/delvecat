import { useEffect, useMemo, useState } from "react";

/** Work that yields now and then (a generator), run a slice of about ``budgetMs`` at a time
 * with a pause between, so a walk over millions of relationships never holds the page. */
export function runSliced<T>(work: Generator<void, T>, budgetMs = 25): { promise: Promise<T>; cancel: () => void } {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const promise = new Promise<T>((resolve, reject) => {
    const step = () => {
      if (stopped) return;
      const until = performance.now() + budgetMs;
      try {
        for (;;) {
          const r = work.next();
          if (r.done) return resolve(r.value);
          if (performance.now() >= until) break;
        }
      } catch (e) {
        return reject(e);
      }
      timer = setTimeout(step, 0);
    };
    step();
  });
  return { promise, cancel: () => { stopped = true; clearTimeout(timer); } };
}

/** Runs the generator to the end at once. */
export function finish<T>(work: Generator<void, T>): T {
  for (;;) {
    const r = work.next();
    if (r.done) return r.value;
  }
}

/** Work done while drawing before the rest is left to slices: most walks end within it. */
const FIRST_MS = 10;

/** The result of sliced work, undefined until it is done; worked out again when ``deps``
 * change. Its first few ms run while drawing, so short work (most objects, small catalogs)
 * shows at once; longer work goes on a slice at a time and draws when done. */
export function useSliced<T>(make: () => Generator<void, T>, deps: unknown[]): T | undefined {
  const job = useMemo(() => {
    const j = { work: undefined as unknown as Generator<void, T>, value: undefined as T | undefined, done: false, failed: undefined as { error: unknown } | undefined, triedInRender: false };
    // Done is noted the moment the work ends, not later: a second run of the effect (React's
    // strict mode, a page shown again) must not step the finished work and lose its result.
    j.work = (function* () {
      try {
        j.value = yield* make();
        j.done = true;
        return j.value;
      } catch (error) {
        j.failed = { error };
        j.done = true;
        throw error;
      }
    })();
    return j;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  const [, redraw] = useState(0);
  // Work that failed in a slice fails here, where the page's error boundary sees it.
  if (job.failed) throw job.failed.error;
  // A slice while drawing once per job only: drawn again (strict mode, a parent redrawn), the
  // page is not held again; the rest goes on in slices.
  if (!job.done && !job.triedInRender) {
    job.triedInRender = true;
    const until = performance.now() + FIRST_MS;
    for (;;) {
      if (job.work.next().done) break;
      if (performance.now() >= until) break;
    }
    // (Checked again: the steps just taken may have failed.)
    const failed = job.failed as { error: unknown } | undefined;
    if (failed) throw failed.error;
  }
  useEffect(() => {
    if (job.done) return;
    const run = runSliced(job.work);
    void run.promise.then(() => redraw((n) => n + 1), () => redraw((n) => n + 1));
    return run.cancel;
  }, [job]);
  return job.value;
}

/** A stable merge sort that yields every few thousand items, so a caller can sort a very long
 * list a slice at a time: runs of SORT_RUN sorted at once, then merged pairwise. */
export function* sortSteps<T>(list: T[], cmp: (a: T, b: T) => number): Generator<void, T[]> {
  let runs: T[][] = [];
  for (let i = 0; i < list.length; i += SORT_RUN) {
    runs.push(list.slice(i, i + SORT_RUN).sort(cmp));
    yield;
  }
  while (runs.length > 1) {
    const next: T[][] = [];
    for (let r = 0; r < runs.length; r += 2) {
      if (r + 1 === runs.length) { next.push(runs[r]); continue; }
      const a = runs[r], b = runs[r + 1];
      const out: T[] = new Array(a.length + b.length);
      let i = 0, j = 0, k = 0;
      while (i < a.length && j < b.length) {
        out[k++] = cmp(b[j], a[i]) < 0 ? b[j++] : a[i++]; // ties: the earlier run first
        if ((k & (SORT_RUN - 1)) === 0) yield;
      }
      while (i < a.length) out[k++] = a[i++];
      while (j < b.length) out[k++] = b[j++];
      next.push(out);
    }
    runs = next;
  }
  return runs[0] ?? [];
}
const SORT_RUN = 4096;
