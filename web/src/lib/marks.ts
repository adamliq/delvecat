/**
 * One mark per object type, the same in every graph (the object, data flow and deployment
 * graphs, the relation graph on an object's page): its area's shape, a shade of the area's
 * colour for the type, and the colour its letters are written in.
 *
 * Shades are worked out here, not left to the browser, so each can be checked: every fill is
 * at least 3:1 against the graph's surface in its theme (WCAG 1.4.11), and its letters at
 * least 4.5:1 against the fill. Light and dark values go to CSS as variables (--mark-l,
 * --mark-d, --ink-l, --ink-d); the stylesheet picks the theme's pair.
 */
import { TYPE_GROUPS, typeGroup } from "./labels";

export type MarkShape = "square" | "diamond" | "circle" | "hexagon" | "triangle" | "pentagon" | "triangleDown";

/** The object graph's areas, in the order they are laid out: a distinct shape each, and the
 * categorical colours in fixed order (light and dark, as the stylesheet's --viz-slot-*). */
export const AREAS = [
  { id: "access", label: "Platform and access", shape: "diamond", light: "#6250d6", dark: "#9085e9", css: "var(--viz-slot-7, #6250d6)" },
  { id: "inputs", label: "Inputs and forwarding", shape: "square", light: "#1baf7a", dark: "#199e70", css: "var(--viz-slot-3, #1baf7a)" },
  { id: "data", label: "Data", shape: "circle", light: "#2a78d6", dark: "#3987e5", css: "var(--viz-slot-1, #2a78d6)" },
  { id: "knowledge", label: "Knowledge objects", shape: "hexagon", light: "#eda100", dark: "#c98500", css: "var(--viz-slot-4, #eda100)" },
  { id: "use", label: "Searches and dashboards", shape: "triangle", light: "#eb6834", dark: "#d95926", css: "var(--viz-slot-2, #eb6834)" },
  { id: "security", label: "Security", shape: "pentagon", light: "#e87ba4", dark: "#d55181", css: "var(--viz-slot-5, #e87ba4)" },
  { id: "other", label: "Other", shape: "triangleDown", light: "#9aa1ab", dark: "#6b7380", css: "var(--viz-neutral, #9aa1ab)" },
] as const satisfies readonly { id: string; label: string; shape: MarkShape; light: string; dark: string; css: string }[];
export type AreaId = (typeof AREAS)[number]["id"];

/** The graph's surface in each theme (the stylesheet's --surface). */
export const SURFACE = { light: "#ffffff", dark: "#171a20" } as const;

const AREA_OF_GROUP: Record<string, AreaId> = {
  "Platform and access": "access",
  "Inputs and forwarding": "inputs",
  Data: "data",
  "Knowledge objects": "knowledge",
  "Searches, alerts and dashboards": "use",
  "Enterprise Security": "security",
  SOAR: "security",
  "UEBA and Exposure Analytics": "security",
};

/** A type's area. A deployment server (a type the catalog does not have) is a machine that
 * sends out inputs: with inputs and forwarding. */
export const areaOfType = (type: string): AreaId => (type === "deploymentServer" ? "inputs" : AREA_OF_GROUP[typeGroup(type)] ?? "other");
export const areaDef = (id: string) => AREAS.find((a) => a.id === id) ?? AREAS[AREAS.length - 1];

// --- colour arithmetic (sRGB, as CSS color-mix in srgb) --------------------------------------
type Rgb = [number, number, number];
const rgb = (hex: string): Rgb => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)) as Rgb;
const hex = (c: Rgb) => `#${c.map((v) => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, "0")).join("")}`;
const mix = (a: string, b: string, p: number) => { const x = rgb(a), y = rgb(b); return hex(x.map((v, i) => v * p + y[i] * (1 - p)) as Rgb); };
const luminance = (h: string) => {
  const [r, g, b] = rgb(h).map((v) => { const s = v / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
/** WCAG contrast ratio between two colours. */
export const contrast = (a: string, b: string) => { const x = luminance(a), y = luminance(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

/** A type's own shade of its area's colour (as Neo4j Bloom styles each label): the order of
 * the type in its group picks how much black or white is mixed in. */
const SHADES: [number, string][] = [[1, "#000000"], [0.72, "#000000"], [0.7, "#ffffff"], [0.54, "#000000"], [0.52, "#ffffff"], [0.86, "#000000"], [0.84, "#ffffff"]];

const INK = { dark: "#000000", light: "#ffffff" };

/** A fill moved toward black (on light) or white (on dark) until it reads against the surface. */
function readable(fill: string, theme: "light" | "dark"): string {
  const surface = SURFACE[theme], toward = theme === "light" ? "#000000" : "#ffffff";
  let f = fill;
  for (let i = 0; i < 40 && contrast(f, surface) < 3; i++) f = mix(f, toward, 0.94);
  return f;
}
/** The letters on a fill: whichever of near-black and white reads better (one always passes 4.5:1). */
const inkOn = (fill: string) => (contrast(fill, INK.dark) >= contrast(fill, INK.light) ? INK.dark : INK.light);

export interface Mark { type: string; area: AreaId; shape: MarkShape; light: { fill: string; ink: string }; dark: { fill: string; ink: string } }

const cache = new Map<string, Mark>();
/** A type's mark. */
export function markOf(type: string): Mark {
  let m = cache.get(type);
  if (m) return m;
  const area = areaOfType(type);
  const def = areaDef(area);
  const group = TYPE_GROUPS.find(([g]) => g === typeGroup(type))?.[1] ?? [];
  const [p, toward] = SHADES[Math.max(0, (group as readonly string[]).indexOf(type)) % SHADES.length];
  const pair = (theme: "light" | "dark") => {
    const fill = readable(mix(def[theme], toward, p), theme);
    return { fill, ink: inkOn(fill) };
  };
  m = { type, area, shape: def.shape, light: pair("light"), dark: pair("dark") };
  cache.set(type, m);
  return m;
}

/** The CSS variables a mark is drawn with (class "mark" on the shape, "mark-ink" on its letters). */
export function markStyle(type: string): Record<string, string> {
  const m = markOf(type);
  return { "--mark-l": m.light.fill, "--mark-d": m.dark.fill, "--ink-l": m.light.ink, "--ink-d": m.dark.ink };
}
