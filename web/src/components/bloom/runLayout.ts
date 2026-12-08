/** The force layouts' common loop (the object graphs and the schema network): a fixed number
 * of steps, a batch a frame, so the page never waits and the same input always lands in the
 * same place (on a timer, how far it got would depend on timing). */

/** Layout work per frame, so the page keeps drawing and responding. */
const FRAME_MS = 12;

export function runLayout(sim: { tick(): unknown; alpha(): number; alphaMin(): number },
  { perFrame, max, onFrame, onDone }: { perFrame: number; max: number; onFrame?: () => void; onDone: () => void }): () => void {
  let steps = 0, frame = 0, stopped = false;
  const step = () => {
    if (stopped) return;
    // At most ``perFrame`` steps, and no more than FRAME_MS of them (always one): with
    // hundreds of objects a step takes several ms. Only how the steps are spread over frames
    // changes, so the layout still lands in the same place.
    const until = performance.now() + FRAME_MS;
    for (let i = 0; i < perFrame && steps < max && sim.alpha() > sim.alphaMin() && (i === 0 || performance.now() < until); i++, steps++) sim.tick();
    onFrame?.();
    if (steps < max && sim.alpha() > sim.alphaMin()) { frame = requestAnimationFrame(step); return; }
    onDone();
  };
  frame = requestAnimationFrame(step);
  return () => { stopped = true; cancelAnimationFrame(frame); };
}
