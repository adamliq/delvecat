/**
 * Light, dark or automatic. Automatic follows the system; inside Splunk it follows the
 * user's Splunk theme (Settings > Preferences) when one is set. The choice is kept in
 * this browser.
 */
import { IN_SPLUNK, splunkdUrl } from "./splunkSource";

export type ThemeChoice = "auto" | "light" | "dark";
const KEY = "delvecat.theme";

export function savedTheme(): ThemeChoice {
  try {
    const v = globalThis.localStorage?.getItem(KEY);
    return v === "light" || v === "dark" ? v : "auto";
  } catch {
    return "auto";
  }
}

function apply(theme: "light" | "dark" | null) {
  const root = globalThis.document?.documentElement;
  if (!root) return;
  if (theme) root.dataset.theme = theme;
  else delete root.dataset.theme;
}

/** Splunk's theme for this user ("light" or "dark"), or null when it is not set or cannot be read. */
export async function splunkTheme(fetchFn: (u: string, i?: RequestInit) => Promise<Response> = (u, i) => fetch(u, i)): Promise<"light" | "dark" | null> {
  try {
    const r = await fetchFn(splunkdUrl("/servicesNS/-/user-prefs/data/user-prefs/general?output_mode=json"), { credentials: "same-origin" });
    if (!r.ok) return null;
    const t = ((await r.json()) as { entry?: { content?: { theme?: string } }[] }).entry?.[0]?.content?.theme;
    return t === "dark" ? "dark" : t === "light" || t === "enterprise" ? "light" : null;
  } catch {
    return null;
  }
}

let applied = 0; // counts the choices applied: a later one wins over Splunk's theme still loading

export async function applyTheme(choice: ThemeChoice = savedTheme(), fetchFn?: Parameters<typeof splunkTheme>[0], inSplunk = IN_SPLUNK): Promise<void> {
  const mine = ++applied;
  if (choice !== "auto") return apply(choice);
  apply(null); // the system's, until Splunk's is known
  if (!inSplunk) return;
  const theme = await splunkTheme(fetchFn);
  // The viewer may have chosen light or dark (or auto again) while it loaded.
  if (mine === applied) apply(theme);
}

export function chooseTheme(choice: ThemeChoice): void {
  try {
    if (choice === "auto") globalThis.localStorage?.removeItem(KEY);
    else globalThis.localStorage?.setItem(KEY, choice);
  } catch {
    // storage blocked: applies to this page only
  }
  void applyTheme(choice);
  // Every theme control on the page (the footer's, the palette's) shows the choice.
  globalThis.dispatchEvent?.(new CustomEvent("delvecat:theme", { detail: choice }));
}

/** The theme commands of the Go to palette (R-57): typed "theme", "dark" or "light". */
export const THEME_COMMANDS: { choice: ThemeChoice; label: string; words: string }[] = [
  { choice: "light", label: "Theme: light", words: "theme light colours colors mode" },
  { choice: "dark", label: "Theme: dark", words: "theme dark colours colors mode night" },
  { choice: "auto", label: "Theme: automatic", words: "theme automatic auto system colours colors mode" },
];

/** The theme commands matching what is typed (lower case). Each typed word has to start one
 *  of a command's words, so "theme light" (the label's own words) finds "Theme: light". */
export function matchThemeCommands(t: string): typeof THEME_COMMANDS {
  const qs = t.split(/\s+/).filter(Boolean);
  if (!qs.length) return [];
  return THEME_COMMANDS.filter((c) => {
    const words = c.words.split(" ");
    return qs.every((q) => words.some((w) => w.startsWith(q))) || c.label.toLowerCase().includes(t);
  });
}
