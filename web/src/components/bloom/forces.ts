/** A force that keeps each object inside its column (Areas, Data flow): a hub's many members
 * stack up and down their own column instead of bursting into the next ones. Pinned objects
 * stay where they were put. */
import type { SimulationNodeDatum } from "d3-force";

export function forceBand<N extends SimulationNodeDatum>(centre: (n: N) => number, half: (n: N) => number) {
  let nodes: N[] = [];
  const force = () => {
    // The middle of the drawing (up and down): a push the band stops sideways goes away from it.
    let my = 0, k = 0;
    for (const n of nodes) if (n.y != null) { my += n.y; k++; }
    my = k ? my / k : 0;
    for (const n of nodes) {
      if (n.fx != null || n.x == null) continue;
      const c = centre(n), h = Math.max(0, half(n));
      // Where it is about to move (the step adds the velocity after every force), held to the
      // band; what the band stops sideways moves it up or down instead, so a crowded column
      // grows taller rather than piling objects onto one another.
      const next = n.x + (n.vx ?? 0);
      let stopped = 0;
      if (next < c - h) { stopped = c - h - next; n.vx = c - h - n.x; }
      else if (next > c + h) { stopped = next - (c + h); n.vx = c + h - n.x; }
      if (stopped) n.vy = (n.vy ?? 0) + 2 * stopped * ((n.y ?? 0) >= my ? 1 : -1);
    }
  };
  force.initialize = (ns: N[]) => { nodes = ns; };
  return force;
}
