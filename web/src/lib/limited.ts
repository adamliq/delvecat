/** The error a load gives up with once it has been aborted (a newer load replaced it). */
export function abortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const e = new Error("The load was cancelled.");
  e.name = "AbortError";
  return e;
}

/** Throws the abort error when ``signal`` has been aborted. */
export function throwIfAborted(signal?: AbortSignal) {
  if (signal?.aborted) throw abortError(signal);
}

/**
 * ``fn`` over every item, at most ``limit`` at a time, with the results in the items'
 * order (as Promise.all gives them). The first failure, or an abort, stops it: no item
 * starts after that, and the promise rejects with that error.
 */
export async function mapLimited<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < items.length) {
      throwIfAborted(signal);
      const i = next++;
      try {
        out[i] = await fn(items[i], i);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
    throwIfAborted(signal);
  };
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker);
  await Promise.all(workers);
  return out;
}
