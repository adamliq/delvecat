import { useEffect, useState, type DependencyList } from "react";

/**
 * A value worked out just after the page has drawn (in a timer, not during the render), so
 * a slow figure does not hold the page back: undefined until it is ready. The value is kept
 * per dependencies: it is worked out again when they change.
 */
export function useAfterPaint<T>(compute: () => T, deps: DependencyList): T | undefined {
  const [state, setState] = useState<{ deps: DependencyList; value: T } | undefined>();
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => { if (live) setState({ deps, value: compute() }); }, 0);
    return () => { live = false; clearTimeout(t); };
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps
  // A value worked out for other dependencies is not this one.
  return state && state.deps.length === deps.length && state.deps.every((d, i) => Object.is(d, deps[i])) ? state.value : undefined;
}

/**
 * Like useAfterPaint for a count over many items: ``step`` is run on each item for about
 * ``sliceMs`` at a time with pauses between (no long task however many there are, or however
 * slow each is), then ``finish`` gives the value. Undefined until it is done.
 */
export function useCountedInSlices<I, A, T>(items: () => I[], start: () => A, step: (acc: A, item: I) => void, finish: (acc: A) => T, deps: DependencyList, sliceMs = 25, before?: () => Promise<unknown>): T | undefined {
  const [state, setState] = useState<{ deps: DependencyList; value: T } | undefined>();
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    let list: I[] | undefined;
    let acc: A;
    let i = 0;
    const run = () => {
      if (!live) return;
      if (!list) { list = items(); acc = start(); }
      const until = performance.now() + sliceMs;
      while (i < list.length && performance.now() < until) step(acc, list[i++]);
      if (i < list.length) timer = setTimeout(run, 0);
      else setState({ deps, value: finish(acc) });
    };
    // ``before``: what must be ready first (built in slices too), e.g. an index the steps use.
    if (before) void before().then(() => { if (live) timer = setTimeout(run, 0); });
    else timer = setTimeout(run, 0);
    return () => { live = false; clearTimeout(timer); };
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps
  return state && state.deps.length === deps.length && state.deps.every((d, j) => Object.is(d, deps[j])) ? state.value : undefined;
}
