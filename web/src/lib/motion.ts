/** Motion the viewer asked to reduce (R-57): the system's "reduce motion" setting. */
export function reducedMotion(): boolean {
  try {
    return !!globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

/** Scrolling to a part of the page: smooth, or a jump when motion is reduced. */
export const scrollBehavior = (): ScrollBehavior => (reducedMotion() ? "auto" : "smooth");
