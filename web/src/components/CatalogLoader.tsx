import { useEffect, useRef } from "react";
import head from "../assets/delvecat-head.webp";
import { Progress } from "./Progress";

/** The loading screen: Max walks through a cave and his headlamp lights each crystal he
 * finds; on a find he turns to the viewer for a moment. With reduced motion it is a still
 * picture. The text under it says what is being loaded. */
const INK = "#0d1030";
const STAR = "M0,-6 L1.5,-1.5 6,0 1.5,1.5 0,6 -1.5,1.5 -6,0 -1.5,-1.5Z";
const PERIOD = 640;
const FOUND_X = 372;

function leg(x: number, cls: string, fill: string): string {
  return '<g class="cl-leg cl-' + cls + '" transform="translate(' + x + ' -30)"><rect x="-5.5" y="-2" width="11" height="31" rx="5.5" fill="' + fill + '" stroke="' + INK + '" stroke-width="3"/></g>';
}
function sideHead(): string {
  const S = ' stroke="' + INK + '" stroke-width="3" stroke-linejoin="round"';
  return '<g class="cl-face cl-face-side">' +
    '<path d="M44,-90 L55,-110 L61,-86Z" fill="#b9a0a8"' + S + '/>' +
    '<ellipse cx="38" cy="-62" rx="30" ry="26" fill="#d8c2c4"' + S + '/>' +
    '<ellipse cx="58" cy="-51" rx="13" ry="10" fill="#f0e5e2"' + S + '/>' +
    '<path d="M64,-50 l15,-3 M64,-47 l15,3" stroke="' + INK + '" stroke-width="1.5" stroke-linecap="round"/>' +
    '<path d="M67,-58 l7,0 l-3.5,5Z" fill="#b8849c" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>' +
    '<path d="M60,-46 q5,4 10,-1" stroke="' + INK + '" stroke-width="2.5" stroke-linecap="round" fill="none"/>' +
    '<ellipse cx="49" cy="-66" rx="8" ry="9" fill="#fff" stroke="' + INK + '" stroke-width="2.5"/>' +
    '<ellipse cx="51" cy="-66" rx="5.5" ry="7" fill="#f4bc1c"/>' +
    '<ellipse cx="52.5" cy="-66" rx="3.8" ry="5.2" fill="' + INK + '"/>' +
    '<circle cx="54.5" cy="-69" r="1.6" fill="#fff"/>' +
    '<path d="M12,-80 C12,-112 64,-112 66,-82 L74,-79 L74,-76 L12,-76Z" fill="#ffc915"' + S + '/>' +
    '<path d="M15,-85 L64,-85" stroke="#3a3f6b" stroke-width="5"/>' +
    '<path d="M14,-84 L20,-113 L37,-97Z" fill="#b9a0a8"' + S + '/>' +
    '<path d="M19,-90 L22,-105 L31,-97Z" fill="#ff8fa3"/>' +
    '<circle cx="66" cy="-86" r="7.5" fill="#ff4fb0" stroke="' + INK + '" stroke-width="2.5"/>' +
    '<circle cx="67.5" cy="-86" r="3.6" fill="#ffe35a"/>' +
    '</g>';
}
function catMarkup(): string {
  return '<g class="cl-hop"><g class="cl-cat-bob">' +
    '<g class="cl-beam-wrap"><polygon class="cl-beam" points="71,-87 228,-38 190,10" fill="url(#cl-beam)"/></g>' +
    '<g class="cl-tail"><path d="M-34,-40 C-62,-40 -70,-72 -50,-86" fill="none" stroke="' + INK + '" stroke-width="17" stroke-linecap="round"/>' +
    '<path d="M-34,-40 C-62,-40 -70,-72 -50,-86" fill="none" stroke="#b9a0a8" stroke-width="11" stroke-linecap="round"/></g>' +
    leg(-22, "b", "#b9a0a8") + leg(18, "a", "#b9a0a8") +
    '<ellipse cx="-3" cy="-40" rx="36" ry="21" fill="#d8c2c4" stroke="' + INK + '" stroke-width="3"/>' +
    '<path d="M-30,-31 C-16,-20 14,-20 28,-30 C16,-24 -18,-24 -30,-31Z" fill="#f0e5e2"/>' +
    '<rect x="-30" y="-70" width="24" height="22" rx="6" fill="#1f9d8b" stroke="' + INK + '" stroke-width="3"/>' +
    '<path d="M-30,-60 h24" stroke="' + INK + '" stroke-width="2.5"/>' +
    leg(-14, "a", "#d8c2c4") + leg(24, "b", "#d8c2c4") +
    '<g class="cl-head">' + sideHead() + '<g class="cl-face cl-face-front"><image href="' + head + '" x="4" y="-106" width="72" height="72"/></g></g>' +
    '<g class="cl-collar"><path d="M15,-48 Q31,-30 55,-39" fill="none" stroke="' + INK + '" stroke-width="9" stroke-linecap="round"/>' +
    '<path d="M15,-48 Q31,-30 55,-39" fill="none" stroke="#da3450" stroke-width="4.5" stroke-linecap="round"/>' +
    '<circle cx="33" cy="-29.5" r="6.5" fill="#f6c62e" stroke="' + INK + '" stroke-width="2.5"/></g>' +
    '</g></g>';
}

function crystalMarkup(): string {
  return '<g class="cl-shards"><polygon class="cl-c2" points="-17,0 -23,-14 -18,-25 -10,-16 -8,0"/>' +
    '<polygon class="cl-c1" points="-8,0 -10,-33 0,-46 10,-33 8,0"/><path class="cl-facet" d="M0,-46 V0 M-10,-33 L0,-26 10,-33"/>' +
    '<polygon class="cl-c2" points="8,0 10,-18 17,-27 23,-14 18,0"/></g>' +
    '<g class="cl-sparks"><path d="' + STAR + '" transform="translate(-16 -44)"/><path d="' + STAR + '" transform="translate(17 -40)"/><path d="' + STAR + '" transform="translate(1 -60)"/></g>';
}

/** The same cave on every load: a small fixed random sequence. */
function sequence(seed: number) {
  let s = seed;
  return (a: number, b: number) => {
    s = (s * 16807) % 2147483647;
    return a + (b - a) * (s / 2147483647);
  };
}

function spikes(rnd: (a: number, b: number) => number, n: number, base: number, dir: number, hMin: number, hMax: number, wMin: number, wMax: number): string {
  let d = "";
  for (let i = 0; i < n; i++) {
    const x = (PERIOD / n) * i + rnd(0, PERIOD / n), h = rnd(hMin, hMax) * dir, w = rnd(wMin, wMax);
    d += `M${(x - w / 2).toFixed(1)},${base} L${(x - 2).toFixed(1)},${(base + h).toFixed(1)} Q${x.toFixed(1)},${(base + h + 4 * dir).toFixed(1)} ${(x + 2).toFixed(1)},${(base + h).toFixed(1)} L${(x + w / 2).toFixed(1)},${base}Z`;
  }
  return d;
}

/** A path drawn twice, side by side, so the layer can scroll round without a seam. */
function twice(d: string, attrs: string): string {
  return `<path d="${d}" ${attrs}/><path d="${d}" ${attrs} transform="translate(${PERIOD} 0)"/>`;
}

function sceneMarkup(rnd: (a: number, b: number) => number): string {
  let pebbles = "";
  for (let i = 0; i < 14; i++) {
    const x = rnd(0, PERIOD), y = rnd(204, 232), r = rnd(3, 8);
    pebbles += `M${(x - r).toFixed(1)},${y.toFixed(1)} a${r.toFixed(1)},${(r * 0.5).toFixed(1)} 0 1 0 ${(2 * r).toFixed(1)},0Z`;
  }
  return (
    '<defs><linearGradient id="cl-beam" gradientUnits="userSpaceOnUse" x1="36" y1="-78" x2="200" y2="-12"><stop offset="0" stop-color="#ffe35a" stop-opacity=".7"/><stop offset="1" stop-color="#ffe35a" stop-opacity="0"/></linearGradient>' +
    '<linearGradient id="cl-cave" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1b1552"/><stop offset=".6" stop-color="#2a1f72"/><stop offset="1" stop-color="#151b4d"/></linearGradient>' +
    '<radialGradient id="cl-lake"><stop offset="0" stop-color="#3fb5ff" stop-opacity=".45"/><stop offset="1" stop-color="#3fb5ff" stop-opacity="0"/></radialGradient></defs>' +
    '<rect width="640" height="240" fill="url(#cl-cave)"/><ellipse cx="470" cy="150" rx="230" ry="70" fill="url(#cl-lake)"/>' +
    `<g data-layer="0.3">${twice(spikes(rnd, 9, 192, -1, 30, 80, 40, 90), 'fill="#2c2278"')}</g>` +
    `<g data-layer="0.6">${twice(spikes(rnd, 11, -2, 1, 22, 70, 22, 46), `fill="#5142ad" stroke="${INK}" stroke-width="3" stroke-linejoin="round"`)}</g>` +
    '<rect y="190" width="640" height="50" fill="#3d2f86"/><rect y="190" width="640" height="4" fill="#5a49b3"/>' +
    `<g data-layer="1">${twice(pebbles, 'fill="#2c2278"')}</g>` +
    '<g data-crystals=""></g>' +
    `<g data-cat="" transform="translate(170 193)">${catMarkup()}</g>`
  );
}

export function CatalogLoader({ stage, share }: { stage: string; share?: number }) {
  const svg = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const rnd = sequence(7);
    el.innerHTML = sceneMarkup(rnd);
    const layers = [...el.querySelectorAll<SVGGElement>("[data-layer]")].map((g) => ({ g, speed: Number(g.dataset.layer) }));
    const cat = el.querySelector<SVGGElement>("[data-cat]")!;
    const hop = cat.querySelector<SVGGElement>(".cl-hop")!;
    const holder = el.querySelector<SVGGElement>("[data-crystals]")!;
    const crystals: { g: SVGGElement; x: number; s: number; lit: boolean }[] = [];
    let last = 300;
    for (let i = 0; i < 5; i++) {
      last += rnd(190, 310);
      const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
      g.setAttribute("class", "cl-xtal");
      g.innerHTML = crystalMarkup();
      holder.appendChild(g);
      crystals.push({ g, x: last, s: rnd(0.8, 1.2), lit: false });
    }
    let offset = 0, turnBack = 0, frame = 0, prev = 0;
    const still = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    const draw = () => {
      for (const l of layers) l.g.setAttribute("transform", `translate(${(-(offset * l.speed) % PERIOD).toFixed(1)} 0)`);
      for (const c of crystals) c.g.setAttribute("transform", `translate(${c.x.toFixed(1)} 193) scale(${c.s.toFixed(2)})`);
    };
    const step = (dt: number, quiet: boolean) => {
      const v = 72 * dt;
      offset += v;
      let far = Math.max(PERIOD, ...crystals.map((c) => c.x));
      for (const c of crystals) {
        c.x -= v;
        if (!c.lit && c.x < FOUND_X) {
          c.lit = true;
          c.g.classList.add("cl-lit");
          if (!quiet) {
            // A hop, and a look at the viewer, then back to the path.
            hop.classList.remove("cl-go");
            void hop.getBoundingClientRect();
            hop.classList.add("cl-go");
            cat.classList.add("cl-found");
            window.clearTimeout(turnBack);
            turnBack = window.setTimeout(() => cat.classList.remove("cl-found"), 1400);
          }
        }
        if (c.x < -50) {
          c.x = far + rnd(170, 300);
          far = c.x;
          c.s = rnd(0.8, 1.2);
          c.lit = false;
          c.g.classList.remove("cl-lit");
        }
      }
    };
    // Start part-way in, so the first frame already shows a crystal found.
    for (let i = 0; i < 260; i++) step(1 / 60, true);
    draw();
    el.classList.toggle("cl-still", still);
    const tick = (t: number) => {
      step(Math.min(0.05, (t - prev) / 1000 || 0), false);
      prev = t;
      draw();
      frame = requestAnimationFrame(tick);
    };
    if (!still) frame = requestAnimationFrame((t) => { prev = t; frame = requestAnimationFrame(tick); });
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(turnBack);
    };
  }, []);
  return (
    <div className="cat-loader">
      <svg ref={svg} viewBox="0 0 640 240" aria-hidden="true" />
      {typeof share === "number" ? <Progress share={share} stage={stage} label="Opening the catalog" /> : <p className="muted" role="status">{stage}</p>}
    </div>
  );
}
