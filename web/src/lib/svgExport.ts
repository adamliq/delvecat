/**
 * A drawing as a file: an SVG with its styles written onto each element (the page's
 * stylesheet and theme colours do not travel with it), or a PNG drawn from that.
 */
const PROPS = ["fill", "fill-opacity", "stroke", "stroke-width", "stroke-opacity", "stroke-dasharray", "stroke-linejoin", "opacity",
  "font-family", "font-size", "font-weight", "letter-spacing", "paint-order", "visibility", "text-anchor", "dominant-baseline"];

/** The drawing with its computed styles inlined, on the background it has on the page. */
export function standaloneSvg(svg: SVGSVGElement): string {
  const copy = svg.cloneNode(true) as SVGSVGElement;
  const from = [svg, ...svg.querySelectorAll("*")], to = [copy, ...copy.querySelectorAll("*")];
  from.forEach((el, i) => {
    const cs = getComputedStyle(el);
    const style = PROPS.map((p) => `${p}:${cs.getPropertyValue(p)}`).join(";");
    (to[i] as Element).setAttribute("style", style);
    (to[i] as Element).removeAttribute("class");
  });
  const [, , w, h] = (svg.getAttribute("viewBox") ?? "0 0 1100 640").split(/\s+/).map(Number);
  copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  copy.setAttribute("width", String(w)); copy.setAttribute("height", String(h));
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("width", "100%"); bg.setAttribute("height", "100%");
  bg.setAttribute("fill", getComputedStyle(svg).backgroundColor || "#fff");
  copy.insertBefore(bg, copy.firstChild);
  return new XMLSerializer().serializeToString(copy);
}

const save = (blob: Blob, name: string) => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

export function downloadSvg(svg: SVGSVGElement, name: string) {
  save(new Blob([standaloneSvg(svg)], { type: "image/svg+xml" }), `${name}.svg`);
}

/** A PNG at twice the drawing's size. */
export async function downloadPng(svg: SVGSVGElement, name: string) {
  const text = standaloneSvg(svg);
  const [, , w, h] = (svg.getAttribute("viewBox") ?? "0 0 1100 640").split(/\s+/).map(Number);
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
