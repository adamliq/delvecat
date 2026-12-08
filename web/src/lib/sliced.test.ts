import { describe, expect, it } from "vitest";
import { finish, runSliced } from "./sliced";

function* count(n: number): Generator<void, number> {
  let s = 0;
  for (let i = 0; i < n; i++) { s += i; if (i % 10 === 0) yield; }
  return s;
}

describe("sliced work", () => {
  it("runs to the end at once", () => expect(finish(count(100))).toBe(4950));
  it("runs a slice at a time, with pauses, to the same result", async () => {
    let slices = 0;
    function* slow(): Generator<void, string> {
      for (let i = 0; i < 5; i++) { const until = performance.now() + 8; while (performance.now() < until) { /* busy */ } slices++; yield; }
      return "done";
    }
    const run = runSliced(slow(), 5);
    expect(slices).toBe(1); // the first slice ran at once; the rest wait their turn
    expect(await run.promise).toBe("done");
    expect(slices).toBe(5);
  });
  it("stops when cancelled", async () => {
    let steps = 0;
    function* forever(): Generator<void, never> { for (;;) { const until = performance.now() + 3; while (performance.now() < until) { /* busy */ } steps++; yield; } }
    const run = runSliced(forever(), 1);
    run.cancel();
    const at = steps;
    await new Promise((r) => setTimeout(r, 30));
    expect(steps).toBe(at);
  });
});
