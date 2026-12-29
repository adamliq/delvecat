// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { downloadSvg, exportSvg, standaloneSvg } from "./svgExport";

const NS = "http://www.w3.org/2000/svg";

// A small graph as the page draws it: classes for the stylesheet, a tap target, and a stage
// that the pan and zoom move.
function drawing(viewBox = "0 0 1100 640") {
  document.body.innerHTML = `
    <style>.node { fill: rgb(255, 0, 0); stroke-width: 3px; } svg { background-color: rgb(1, 2, 3); }</style>
    <svg xmlns="${NS}" viewBox="${viewBox}" class="bloom-svg">
      <g class="stage" transform="translate(40,20) scale(2)">
        <circle class="node" r="5"></circle>
        <circle class="bloom-hit" r="20"></circle>
        <text class="label">web</text>
      </g>
    </svg>`;
  return document.querySelector("svg") as SVGSVGElement;
}

function icon() {
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 18 18");
  s.appendChild(document.createElementNS(NS, "rect"));
  return s as SVGSVGElement;
}

const parse = (text: string) => new DOMParser().parseFromString(text, "image/svg+xml").documentElement;

describe("svgExport: a drawing as a file", () => {
  beforeEach(() => { document.body.style.color = "rgb(10, 20, 30)"; });
  afterEach(() => { document.body.innerHTML = ""; });

  it("writes each element's computed styles onto it, drops classes and tap targets", () => {
    const svg = drawing();
    const out = parse(standaloneSvg(svg));
    expect(out.getAttribute("xmlns")).toBe(NS);
    expect(out.getAttribute("width")).toBe("1100");
    expect(out.getAttribute("height")).toBe("640");
    expect(out.querySelectorAll("[class]")).toHaveLength(0);
    // The tap target is gone; the node and its label stay.
    expect(out.querySelectorAll("circle")).toHaveLength(1);
    const node = out.querySelector("circle")!;
    expect(node.getAttribute("style")).toContain("fill:rgb(255, 0, 0)");
    expect(node.getAttribute("style")).toContain("stroke-width:3px");
    // On the background it has on the page, first so it is drawn under the rest.
    const bg = out.firstElementChild!;
    expect(bg.tagName).toBe("rect");
    expect(bg.getAttribute("fill")).toBe("rgb(1, 2, 3)");
    // The page's drawing is left as it was.
    expect(svg.querySelectorAll(".bloom-hit")).toHaveLength(1);
    expect(svg.querySelector("circle")!.getAttribute("style")).toBeNull();
  });

  it("adds a title, a subtitle and a key, and grows the view to fit them", () => {
    const svg = drawing();
    const { text, w, h } = exportSvg(svg, {
      title: "Object graph",
      subtitle: "From acme:index:web",
      key: [{ icon: icon(), text: "Index" }, { icon: icon(), text: "Role" }],
    });
    const out = parse(text);
    const words = [...out.querySelectorAll(":scope > text")].map((t) => t.textContent);
    expect(words).toEqual(["Object graph", "From acme:index:web", "Index", "Role"]);
    // 52 above (title and subtitle), one key row of 22 and 16 of margin below.
    expect(out.getAttribute("viewBox")).toBe("0 -52 1100 730");
    expect([w, h]).toEqual([1100, 730]);
    expect(out.querySelectorAll(":scope > svg")).toHaveLength(2);
  });

  it("puts a long key entry on a row of its own and shortens one too long for the width", () => {
    const svg = drawing("0 0 400 300");
    const long = "x".repeat(200);
    const { text, h } = exportSvg(svg, { title: "T", key: [{ icon: icon(), text: "A" }, { icon: icon(), text: long }, { icon: icon(), text: "B" }] });
    const out = parse(text);
    const keyText = [...out.querySelectorAll(":scope > text")].slice(1);
    // Rows: "A"; the long one; "B".
    const ys = keyText.map((t) => Number(t.getAttribute("y")));
    expect(new Set(ys).size).toBe(3);
    expect(keyText[1].textContent!.endsWith("…")).toBe(true);
    expect(keyText[1].textContent!.length).toBeLessThan(long.length);
    expect(h).toBe(34 + 300 + 3 * 22 + 16);
  });

  it("draws the whole graph, without the view's pan and zoom, when asked", () => {
    const svg = drawing();
    const stage = svg.querySelector("g.stage") as SVGGElement;
    const { text } = exportSvg(svg, { title: "T", whole: { box: [-100, -50, 2100, 950], stage } });
    const out = parse(text);
    expect(out.querySelector("g")!.hasAttribute("transform")).toBe(false);
    // A graph wider than 1100 has its words scaled with it (here twice) and is written at
    // its size over that scale.
    expect(out.getAttribute("viewBox")).toBe(`-100 ${-50 - 34 * 2} 2200 ${1000 + 34 * 2}`);
    expect(out.getAttribute("width")).toBe("1100");
    expect(svg.querySelector("g.stage")!.getAttribute("transform")).toBe("translate(40,20) scale(2)");
  });

  it("saves an .svg file through a temporary link", () => {
    vi.useFakeTimers();
    const created: Blob[] = [];
    const revoke = vi.fn();
    vi.stubGlobal("URL", Object.assign(Object.create(URL), { createObjectURL: (b: Blob) => { created.push(b); return "blob:x"; }, revokeObjectURL: revoke }));
    const clicked: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { clicked.push(this.download); });
    try {
      downloadSvg(drawing(), "graph");
      expect(clicked).toEqual(["graph.svg"]);
      expect(created[0].type).toBe("image/svg+xml");
      vi.advanceTimersByTime(1000);
      expect(revoke).toHaveBeenCalledWith("blob:x");
    } finally {
      click.mockRestore();
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });
});
