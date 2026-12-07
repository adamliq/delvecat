import { describe, expect, it } from "vitest";
import { forceCollide, forceSimulation, forceX, forceY } from "d3-force";
import { forceBand } from "./forces";

describe("forceBand", () => {
  it("keeps 400 members of one column inside it, stacked up and down", () => {
    const ns = Array.from({ length: 400 }, (_, i) => ({ id: i, x: 500 + (i % 7), y: 300 + (i % 5) }));
    const sim = forceSimulation(ns)
      .force("x", forceX(500).strength(0.9))
      .force("y", forceY(300).strength(0.05))
      .force("collide", forceCollide(17))
      .force("band", forceBand(() => 500, () => 66 - 9))
      .stop();
    for (let i = 0; i < 160; i++) sim.tick();
    expect(Math.min(...ns.map((n) => n.x!))).toBeGreaterThanOrEqual(500 - 57);
    expect(Math.max(...ns.map((n) => n.x!))).toBeLessThanOrEqual(500 + 57);
    expect(Math.max(...ns.map((n) => n.y!)) - Math.min(...ns.map((n) => n.y!))).toBeGreaterThan(600);
  });
  it("turns what the band stops sideways into height: a crowded column ends with no objects on top of one another", () => {
    const ns = Array.from({ length: 150 }, (_, i) => ({ id: i, x: 500 + (i % 9) * 3, y: 300 + (i % 4) }));
    const sim = forceSimulation(ns)
      .force("x", forceX(500).strength(0.9))
      .force("y", forceY(300).strength(0.05))
      .force("collide", forceCollide(17).iterations(2))
      .force("band", forceBand(() => 500, () => 57))
      .alphaDecay(0.05)
      .stop();
    for (let i = 0; i < 160; i++) sim.tick();
    let overlapping = 0;
    for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) if (Math.hypot(ns[i].x! - ns[j].x!, ns[i].y! - ns[j].y!) < 18) overlapping++;
    expect(overlapping).toBe(0);
  });
  it("does not grow a column without end when its objects are pulled sideways towards a pin", () => {
    const hub = { id: -1, x: 1600, y: 300, fx: 1600, fy: 300 };
    const ns = Array.from({ length: 12 }, (_, i) => ({ id: i, x: 500, y: 250 + i * 10 }));
    const sim = forceSimulation([hub, ...ns])
      .force("pull", forceX(1600).strength(0.3))
      .force("y", forceY(300).strength(0.05))
      .force("collide", forceCollide(17))
      .force("band", forceBand((n) => ((n as { id: number }).id < 0 ? 1600 : 500), () => 57))
      .stop();
    for (let i = 0; i < 300; i++) sim.tick();
    expect(Math.max(...ns.map((n) => n.y!)) - Math.min(...ns.map((n) => n.y!))).toBeLessThan(900);
  });
  it("leaves pinned objects where they were put", () => {
    const n = { x: 900, y: 0, fx: 900 };
    forceSimulation([n]).force("band", forceBand(() => 500, () => 50)).stop().tick();
    expect(n.x).toBe(900);
  });
});
