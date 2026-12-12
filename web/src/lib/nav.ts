/** The menu bar: pages grouped into a few menus, and which menu a page belongs to. */

export interface NavItem {
  to: string;
  label: string;
  hint: string;
}
export interface NavMenu {
  id: string;
  label: string;
  items: NavItem[];
  /** Other paths that belong to this menu (object pages, command pages...). */
  also: string[];
}

export const MENUS: NavMenu[] = [
  {
    id: "explore",
    label: "Explore",
    items: [
      { to: "/search", label: "Browse", hint: "Search and filter every object" },
      { to: "/domains", label: "Domains", hint: "Business domains and data products" },
      { to: "/schemas", label: "Schemas", hint: "Fields of sourcetypes, lookups and collections" },
      { to: "/compare", label: "Compare fields", hint: "Two or more schemas side by side" },
      { to: "/graph", label: "Object graph", hint: "Every object and relationship, explored one hop at a time" },
      { to: "/glossary", label: "Glossary", hint: "Business terms and the fields they name" },
    ],
    also: ["/entity/", "/products/", "/properties"],
  },
  {
    id: "platform",
    label: "Platform",
    items: [
      { to: "/servers", label: "Servers", hint: "Every Splunk server, one row per machine: roles, version, OS, data sent, deployment and findings" },
      { to: "/datasize", label: "Data size", hint: "Disk, license and events by stack, index and sourcetype; indexes near their size cap" },
      { to: "/dataflow", label: "Data flow", hint: "How data is collected, routed, stored and read" },
      { to: "/deployment", label: "Deployment", hint: "Deployment servers: tiers, server classes, apps, clients and where data goes" },
      { to: "/stacks", label: "Stacks", hint: "Knowledge objects the same, different or on one stack only" },
    ],
    also: [],
  },
  {
    id: "quality",
    label: "Health",
    items: [
      { to: "/findings", label: "Findings", hint: "Problems to fix, by severity" },
      { to: "/health", label: "Health", hint: "Data, searches, forwarders and tokens" },
      { to: "/coverage", label: "Coverage", hint: "Detections against MITRE ATT&CK" },
      { to: "/governance", label: "Governance", hint: "Sensitive data and who can reach it" },
      { to: "/rest-exposure", label: "REST exposure", hint: "REST routes (restmap.conf), the Splunk Web rules that expose them, and their methods" },
      { to: "/changes", label: "Changes", hint: "What changed since earlier builds" },
    ],
    also: [],
  },
  {
    id: "analyse",
    label: "Analyse",
    items: [
      { to: "/insights", label: "Insights", hint: "Documentation, usage, owners and commands" },
      { to: "/sql", label: "SQL", hint: "Query the catalog with SQL" },
    ],
    also: ["/commands/"],
  },
];

export const HELP: NavItem = { to: "/help", label: "Help", hint: "How to use Licoryx Delvecat" };
export const WELCOME: NavItem = { to: "/welcome", label: "Getting started", hint: "What Delvecat does, where to look and first steps" };
export const TEST_LIBRARY: NavItem = { to: "/test-library", label: "Test library", hint: "Every numbered check a build runs: when it warns, when it is critical, how to fix it" };
export const BUILD_PARTS: NavItem = { to: "/build-parts", label: "Build parts", hint: "Every part a build collects, step by step: REST endpoints and searches" };
/** The Help menu, at the end of the bar. */
export const HELP_MENU: NavMenu = { id: "help", label: "Help", items: [WELCOME, HELP, TEST_LIBRARY, BUILD_PARTS], also: ["/checks"] };
export const ADMIN: NavItem[] = [
  { to: "/build", label: "Build", hint: "Build, schedule, export and import the catalog" },
  { to: "/testing", label: "Connectivity", hint: "Connectivity to other stacks; what limited the build" },
];

/** Every page, for the command palette. */
export const ALL_PAGES: NavItem[] = [
  { to: "/", label: "Home", hint: "Overview of the catalog" },
  ...MENUS.flatMap((m) => m.items),
  ...HELP_MENU.items,
];

/** The menu a path belongs to (for highlighting), or undefined. */
export function menuOf(pathname: string): string | undefined {
  for (const m of [...MENUS, HELP_MENU]) {
    if (m.items.some((i) => pathname === i.to || pathname.startsWith(`${i.to}/`))) return m.id;
    if (m.also.some((p) => pathname === p || pathname.startsWith(p))) return m.id;
  }
  if (ADMIN.some((i) => pathname.startsWith(i.to))) return "admin";
  return undefined;
}

/** "2 h ago", "3 days ago": how long ago a time was. */
export function ago(iso: string, now = Date.now()): string {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "at an unknown time";
  const s = Math.max(0, (now - t) / 1000);
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400 * 1.5) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

/** Days before the build that the oldest part of the catalog was measured, when it is a day
 * or more: an imported stack's data is as old as the copy taken (sent, or failing that,
 * imported). Undefined when every part is as fresh as the build. */
export function oldestMeasured(bundle: { generatedAt: string; instances?: { name?: string; id: string; imported?: { at?: string; sentAt?: string } }[]; ingestionReport?: { connector?: string; instance?: string; message?: string }[] }): { days: number; at: string; stack: string } | undefined {
  const built = new Date(bundle.generatedAt).getTime();
  let worst: { days: number; at: string; stack: string } | undefined;
  // A stack's usage and health figures as of when they were measured ("as of …"), which can be
  // well before the build that published them.
  const healthAt = (id: string) => bundle.ingestionReport?.find((r) => r.connector === "health" && (r.instance === id || !r.instance))?.message?.replace(/^as of /, "");
  for (const i of bundle.instances ?? []) {
    const at = i.imported?.sentAt ?? i.imported?.at ?? healthAt(i.id);
    const t = at ? new Date(at).getTime() : NaN;
    if (!Number.isFinite(t)) continue;
    const days = Math.floor((built - t) / 86400000);
    if (days >= 1 && (!worst || days > worst.days)) worst = { days, at: at!, stack: i.name ?? i.id };
  }
  return worst;
}
/** Past this many days stale data is called out. */
export const STALE_DAYS = 7;

const SEEN_KEY = "delvecat.changesSeen";

/** When the viewer last opened the Changes page (to mark builds published since). */
export function changesSeen(): string | null {
  try { return localStorage.getItem(SEEN_KEY); } catch { return null; }
}
export function markChangesSeen(generatedAt: string): void {
  try { localStorage.setItem(SEEN_KEY, generatedAt); } catch { /* private mode */ }
}
