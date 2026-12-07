/**
 * A drawing as a file: an SVG with its styles written onto each element (the page's
 * stylesheet and theme colours do not travel with it), or a PNG drawn from that.
 */
const PROPS = ["fill", "fill-opacity", "stroke", "stroke-width", "stroke-opacity", "stroke-dasharray", "stroke-linejoin", "opacity",
  "font-family", "font-size", "font-weight", "letter-spacing", "paint-order", "visibility", "text-anchor", "dominant-baseline"];

const NS = "http://www.w3.org/2000/svg";

/** A copy of a drawing with each element's computed styles written onto it. */
function inlined(svg: SVGSVGElement): SVGSVGElement {
  const copy = svg.cloneNode(true) as SVGSVGElement;
  const from = [svg, ...svg.querySelectorAll("*")], to = [copy, ...copy.querySelectorAll("*")];
  from.forEach((el, i) => {
    const cs = getComputedStyle(el);
    const style = PROPS.map((p) => `${p}:${cs.getPropertyValue(p)}`).join(";");
    (to[i] as Element).setAttribute("style", style);
    (to[i] as Element).removeAttribute("class");
  });
  // Tap targets are for the page only: a file has none.
  from.forEach((el, i) => { if (el.classList.contains("bloom-hit")) (to[i] as Element).remove(); });
  return copy;
}

/** The drawing with its computed styles inlined, on the background it has on the page. */
export function standaloneSvg(svg: SVGSVGElement): string {
  const copy = inlined(svg);
  const [, , w, h] = (svg.getAttribute("viewBox") ?? "0 0 1100 640").split(/\s+/).map(Number);
  copy.setAttribute("xmlns", NS);
  copy.setAttribute("width", String(w)); copy.setAttribute("height", String(h));
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("width", "100%"); bg.setAttribute("height", "100%");
  bg.setAttribute("fill", getComputedStyle(svg).backgroundColor || "#fff");
  copy.insertBefore(bg, copy.firstChild);
  return new XMLSerializer().serializeToString(copy);
}

export interface ExportOptions {
  /** Written above the graph. */
  title: string;
  /** A second line (what is shown, when, the arrows' meaning). */
  subtitle?: string;
  /** The key under the graph: a small drawing (copied, styles inlined) and its words. */
  key?: { icon: SVGSVGElement; text: string }[];
  /** The whole graph (this box, in the drawing's own units, with the element whose view
   * transform is dropped) instead of what is in view. */
  whole?: { box: [number, number, number, number]; stage: SVGGElement };
}

/** A drawing for a file: a title above, a key below, and the whole graph or what is in view. */
export function exportSvg(svg: SVGSVGElement, o: ExportOptions): { text: string; w: number; h: number } {
  const copy = inlined(svg);
  let [x, y, w, h] = (svg.getAttribute("viewBox") ?? "0 0 1100 640").split(/\s+/).map(Number);
  if (o.whole) {
    // The stage without its pan and zoom: the box is in the stage's units.
    const i = [...svg.querySelectorAll("*")].indexOf(o.whole.stage);
    const st = i >= 0 ? copy.querySelectorAll("*")[i] : null;
    st?.removeAttribute("transform");
    [x, y, w, h] = [o.whole.box[0], o.whole.box[1], o.whole.box[2] - o.whole.box[0], o.whole.box[3] - o.whole.box[1]];
  }
  const ink = getComputedStyle(document.body).color || "#222";
  const scale = Math.max(1, w / 1100); // a large whole graph: the words grow with it
  const font = getComputedStyle(document.body).fontFamily;
  const text = (s: string, tx: number, ty: number, size: number, weight = 400, fill = ink) => {
    const t = document.createElementNS(NS, "text");
    t.setAttribute("x", String(tx)); t.setAttribute("y", String(ty));
    t.setAttribute("style", `font-family:${font};font-size:${size}px;font-weight:${weight};fill:${fill}`);
    t.textContent = s;
    return t;
  };
  const head = (o.subtitle ? 52 : 34) * scale;
  // The key in rows across the width: short entries side by side, long ones a row each.
  const items = o.key ?? [];
  const itemW = 170 * scale, perRow = Math.max(1, Math.floor(w / itemW)), rowH = 22 * scale;
  const maxChars = Math.max(20, Math.floor((w - 48 * scale) / (6.6 * scale)));
  const placed: { icon: SVGSVGElement; text: string; col: number; row: number }[] = [];
  let row = 0, col = 0;
  for (const it of items) {
    const long = it.text.length > 24;
    if (long && col > 0) { row++; col = 0; }
    placed.push({ icon: it.icon, text: long && it.text.length > maxChars ? `${it.text.slice(0, maxChars - 1)}…` : it.text, col, row });
    if (long || ++col >= perRow) { row++; col = 0; }
  }
  const rows = placed.length ? row + (col > 0 ? 1 : 0) : 0;
  const keyH = rows ? rows * rowH + 16 * scale : 0;
  const top = y - head, total = h + head + keyH;
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("x", String(x)); bg.setAttribute("y", String(top)); bg.setAttribute("width", String(w)); bg.setAttribute("height", String(total));
  bg.setAttribute("fill", getComputedStyle(svg).backgroundColor && getComputedStyle(svg).backgroundColor !== "rgba(0, 0, 0, 0)" ? getComputedStyle(svg).backgroundColor : getComputedStyle(document.body).backgroundColor || "#fff");
  copy.insertBefore(bg, copy.firstChild);
  copy.appendChild(text(o.title, x + 12 * scale, top + 24 * scale, 17 * scale, 700));
  if (o.subtitle) copy.appendChild(text(o.subtitle, x + 12 * scale, top + 44 * scale, 12 * scale, 400));
  for (const it of placed) {
    const cx = x + 12 * scale + it.col * itemW, cy = y + h + 8 * scale + it.row * rowH;
    const icon = inlined(it.icon);
    icon.setAttribute("x", String(cx)); icon.setAttribute("y", String(cy));
    icon.setAttribute("width", String(18 * scale)); icon.setAttribute("height", String(18 * scale));
    copy.appendChild(icon);
    copy.appendChild(text(it.text, cx + 24 * scale, cy + 13 * scale, 12 * scale));
  }
  copy.setAttribute("xmlns", NS);
  copy.setAttribute("viewBox", `${x} ${top} ${w} ${total}`);
  copy.setAttribute("width", String(Math.round(w / scale))); copy.setAttribute("height", String(Math.round(total / scale)));
  return { text: new XMLSerializer().serializeToString(copy), w: Math.round(w / scale), h: Math.round(total / scale) };
}

const save = (blob: Blob, name: string) => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

export function downloadSvg(svg: SVGSVGElement, name: string, o?: ExportOptions) {
  save(new Blob([o ? exportSvg(svg, o).text : standaloneSvg(svg)], { type: "image/svg+xml" }), `${name}.svg`);
}

/** A PNG at twice the drawing's size. */
export async function downloadPng(svg: SVGSVGElement, name: string, o?: ExportOptions) {
  const [, , vw, vh] = (svg.getAttribute("viewBox") ?? "0 0 1100 640").split(/\s+/).map(Number);
  const out = o ? exportSvg(svg, o) : { text: standaloneSvg(svg), w: vw, h: vh };
  const { text, w, h } = out;
  const img = new Image();
  const url = URL.createObjectURL(new Blob([text], { type: "image/svg+xml" }));
  try {
    await new Promise<void>((ok, fail) => { img.onload = () => ok(); img.onerror = () => fail(new Error("could not draw the graph")); img.src = url; });
    const canvas = document.createElement("canvas");
    canvas.width = w * 2; canvas.height = h * 2;
    const ctx = canvas.getContext("2d")!;
    ctx.scale(2, 2); ctx.drawImage(img, 0, 0, w, h);
    const blob = await new Promise<Blob | null>((ok) => canvas.toBlob(ok, "image/png"));
    if (blob) save(blob, `${name}.png`);
  } finally { URL.revokeObjectURL(url); }
}
