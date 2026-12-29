import { StackTag } from "./StackTag";
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { useSearchReady, type EntitySearch } from "../lib/search";
import { typeLabel } from "../lib/labels";
import { ALL_PAGES, type NavItem } from "../lib/nav";
import { recentIds } from "../lib/recent";
import type { Catalog } from "../lib/catalog";
import { followedIds, followTarget } from "../lib/follow";
import { entityPath, searchPath } from "../lib/routes";
import { chooseTheme, matchThemeCommands } from "../lib/theme";
import { isPaletteKey, isSearchKey, paletteKeyLabel } from "../lib/keys";

/** An entry of a Menu that is an action (a button), not a page. */
export interface MenuAction { key: string; label: string; hint: string; onSelect: () => void }
type MenuEntry = (NavItem & { badge?: ReactNode }) | MenuAction;
const isAction = (i: MenuEntry): i is MenuAction => "onSelect" in i;

/** Whether the screen is narrow (the bar folds behind a Menu button). */
export function useNarrow(query = "(max-width: 900px)"): boolean {
  const get = () => typeof window !== "undefined" && !!window.matchMedia?.(query).matches;
  const [narrow, setNarrow] = useState(get);
  useEffect(() => {
    const m = window.matchMedia?.(query);
    if (!m) return;
    const on = () => setNarrow(m.matches);
    m.addEventListener?.("change", on);
    return () => m.removeEventListener?.("change", on);
  }, [query]);
  return narrow;
}

/** A menu in the bar: a button that opens its pages. Keyboard: Enter, Space or Arrow Down
 * opens it on the first page, Arrow Up on the last; arrows, Home and End move; Escape
 * closes it and returns to the button; Tab moves on and closes it. Closes on an outside
 * click or navigation. On narrow screens (inside the Menu sheet) its pages are listed
 * under its name instead, one tap away. */
export function Menu({ label, items, active, badge, align = "left", flat = false, buttonClassName, busy = false }: {
  label: string;
  /** Pages (links), or actions (buttons, e.g. Load catalog). */
  items: MenuEntry[];
  active?: boolean;
  badge?: ReactNode;
  align?: "left" | "right";
  /** List the pages under the label (no button): the small-screen Menu sheet. */
  flat?: boolean;
  /** The button's class instead of the bar's menu button (a button such as Load catalog). */
  buttonClassName?: string;
  /** Waiting for what it started (Load catalog opening files): the button does nothing,
   * and keeps focus. */
  busy?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [flatOpen, setFlatOpen] = useState(!!active);
  // Going to a page in another menu opens that menu's fold the next time the sheet shows.
  useEffect(() => { if (active) setFlatOpen(true); }, [active]);
  const [focusAt, setFocusAt] = useState<"first" | "last" | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const location = useLocation();
  // Any navigation closes it, also to the page already open (same path: a new location key).
  useEffect(() => setOpen(false), [location.key]);
  useEffect(() => { if (busy) setOpen(false); }, [busy]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const itemsEls = () => [...(ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
  useEffect(() => {
    if (!open || !focusAt) return;
    const els = itemsEls();
    (focusAt === "first" ? els[0] : els[els.length - 1])?.focus();
    setFocusAt(null);
  }, [open, focusAt]);
  if (flat) {
    const id = `menu-${label.replace(/\W+/g, "-").toLowerCase()}`;
    // In the phone Menu sheet each menu folds: the one holding the current page starts open,
    // so the sheet is a short list of menus rather than every page at once.
    return (
      <div className={`menu menu-flat${active ? " active" : ""}${flatOpen ? " open" : ""}`} role="group" aria-labelledby={id}>
        <button type="button" className="menu-flat-label" id={id} aria-expanded={flatOpen} aria-controls={`${id}-items`} onClick={() => setFlatOpen(!flatOpen)}>
          <span>{label}{badge}</span><span className="menu-caret" aria-hidden>{flatOpen ? "▴" : "▾"}</span>
        </button>
        <div id={`${id}-items`} hidden={!flatOpen}>
        {items.map((i) => isAction(i) ? (
          <button key={i.key} type="button" className="menu-item" onClick={i.onSelect}>
            <span className="menu-item-label">{i.label}</span>
            <span className="menu-item-hint">{i.hint}</span>
          </button>
        ) : (
          <NavLink key={i.to} to={i.to} className={`menu-item${i.groupStart ? " menu-item-group" : ""}`}>
            <span className="menu-item-label">{i.label}{i.badge}</span>
            <span className="menu-item-hint">{i.hint}</span>
          </NavLink>
        ))}
        </div>
      </div>
    );
  }
  // An action: the menu closes and focus goes back to its button first (the item goes away),
  // then it runs (a file picker that opens returns focus there).
  const run = (i: MenuAction) => { setOpen(false); button.current?.focus(); i.onSelect(); };
  const onButtonKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (busy) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setOpen(true);
      setFocusAt(e.key === "ArrowDown" ? "first" : "last");
    }
  };
  const onPanelKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const els = itemsEls();
    const at = els.indexOf(document.activeElement as HTMLElement);
    const move = (i: number) => { e.preventDefault(); els[(i + els.length) % els.length]?.focus(); };
    if (e.key === "ArrowDown") move(at + 1);
    else if (e.key === "ArrowUp") move(at - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(els.length - 1);
    else if (e.key === "Tab") setOpen(false);
  };
  return (
    <div className={`menu${active ? " active" : ""}`} ref={ref}
      onKeyDown={(e) => { if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); button.current?.focus(); } }}>
      <button ref={button} type="button" className={buttonClassName ?? "menu-button"} aria-haspopup="menu" aria-expanded={open}
        aria-disabled={busy || undefined} onClick={() => { if (busy) return; setOpen(!open); if (!open) setFocusAt("first"); }} onKeyDown={onButtonKey}>
        {label}{badge}{buttonClassName ? <span aria-hidden> ▾</span> : <span className="menu-caret" aria-hidden>▾</span>}
      </button>
      {open && (
        <div className={`menu-panel menu-${align}`} role="menu" aria-label={label} onKeyDown={onPanelKey}
          onClick={(e) => { if ((e.target as Element).closest("a")) setOpen(false); }}>
          {items.map((i) => isAction(i) ? (
            <button key={i.key} type="button" role="menuitem" className="menu-item" onClick={() => run(i)}>
              <span className="menu-item-label">{i.label}</span>
              <span className="menu-item-hint">{i.hint}</span>
            </button>
          ) : (
            <NavLink key={i.to} to={i.to} role="menuitem" className={`menu-item${i.groupStart ? " menu-item-group" : ""}`}>
              <span className="menu-item-label">{i.label}{i.badge}</span>
              <span className="menu-item-hint">{i.hint}</span>
            </NavLink>
          ))}
        </div>
      )}
    </div>
  );
}

const name = (e: Entity) => e.displayName ?? e.name;

/** ``value`` once it has stopped changing for ``ms`` (at once when ``ms`` is 0), and a way to
 * take the latest value now (a key that acts on the suggestions). */
export function useSettled<T>(value: T, ms: number): [T, () => void] {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    if (!ms) return;
    const t = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return [ms ? settled : value, () => setSettled(value)];
}

/** How long typing must pause before suggesting: on large catalogs one search takes a few
 * hundred ms, too long to run for every key (and the keys would lag). */
export const suggestDelay = (search?: EntitySearch) => (search && search.size > 20000 ? 150 : 0);

/** The search box: suggestions while typing (Enter opens Browse with the query), and "/"
 * anywhere to jump to it. A combobox: the arrow keys move through the suggestions, and
 * screen readers hear the one chosen. */
export function SearchBox({ search }: { search?: EntitySearch }) {
  const indexReady = useSearchReady(search);
  const [q, setQ] = useState("");
  const [focus, setFocus] = useState(false);
  const [sel, setSel] = useState(-1);
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const listId = useId();
  const [typed, flush] = useSettled(q.trim(), suggestDelay(search));
  // Leaving the box hides the suggestions a moment later (a click on one lands first);
  // coming back before then keeps them.
  const blurTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(blurTimer.current), []);
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
      if (isSearchKey(e, !!typing)) {
        e.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // Pages whose name matches come first (typing "health" offers the Health page), then
  // objects, an exact name first (search ranks those first).
  const suggestions = useMemo(() => {
    const t = typed.toLowerCase();
    if (t.length < 2) return [];
    const pages = ALL_PAGES.filter((p) => p.label.toLowerCase().startsWith(t) || p.keywords?.split(" ").some((w) => w.startsWith(t))).slice(0, 3)
      .map((p) => ({ key: `page:${p.to}`, to: p.to, kind: "Page", label: p.label, spl: false, instance: undefined as string | undefined }));
    const objects = search ? search.suggest(typed, 8 - pages.length)
      .map((e) => ({ key: e.id, to: entityPath(e.id), kind: typeLabel(e.type), label: name(e), spl: e.type === "adhocSearch", instance: e.instance as string | undefined })) : [];
    return [...pages, ...objects];
  // indexReady: suggest again once the full-text index has been built.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, typed, indexReady]);
  // Right after a large catalog opens, only names, apps and descriptions are matched until
  // the word index is built: say so rather than show nothing when those match nothing.
  const waiting = !indexReady && typed.length >= 2 && suggestions.length === 0;
  const open = focus && (suggestions.length > 0 || waiting);
  const all = suggestions.length; // the last option: "All results for …"
  const optionId = (i: number) => `${listId}-${i}`;
  const go = (to: string) => { setFocus(false); setQ(""); setSel(-1); input.current?.blur(); navigate(to); };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      // Still waiting for typing to pause: suggest for what is typed now, from the top.
      if (typed !== q.trim()) { flush(); setSel(e.key === "ArrowDown" ? 0 : -1); return; }
      setSel((s) => (e.key === "ArrowDown" ? Math.min(s + 1, all) : Math.max(s - 1, -1)));
    } else if (e.key === "Escape") {
      // First Escape closes the suggestions, a second clears the box: focus stays here.
      e.preventDefault();
      if (open) { setFocus(false); setSel(-1); } else setQ("");
    }
  };
  return (
    <form className="search-box" role="search" aria-label="Catalog search" onSubmit={(e) => {
      e.preventDefault();
      // Padding is not part of the search; only spaces browse everything.
      go(sel >= 0 && sel < all ? suggestions[sel].to : searchPath({ q: q.trim() }));
    }}>
      <input
        ref={input}
        type="search"
        placeholder="Search pages and objects  ( / )"
        title={`Search pages and objects. ${paletteKeyLabel()} opens Go to.`}
        value={q}
        onChange={(e) => { setQ(e.target.value); setSel(-1); setFocus(true); }}
        onFocus={() => { clearTimeout(blurTimer.current); setFocus(true); }}
        onBlur={() => { blurTimer.current = setTimeout(() => setFocus(false), 150); }}
        onKeyDown={onKey}
        role="combobox"
        aria-label="Search the catalog"
        aria-autocomplete="list"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && sel >= 0 ? optionId(sel) : undefined}
      />
      {open && (
        <ul className="suggest" role="listbox" id={listId} aria-label="Suggestions">
          {suggestions.map((e, i) => (
            <li key={e.key} id={optionId(i)} role="option" aria-selected={i === sel} className={i === sel ? "selected" : undefined}
              onMouseDown={(ev) => { ev.preventDefault(); go(e.to); }}>
              <span className="type-tag">{e.kind}</span> <span className={e.spl ? "spl-title" : undefined}>{e.label}</span>{e.instance && <StackTag instance={e.instance} />}
            </li>
          ))}
          {waiting && <li role="presentation" className="suggest-wait">No name matches yet; other fields are still being indexed.</li>}
          <li id={optionId(all)} role="option" aria-selected={sel === all} className={`suggest-all${sel === all ? " selected" : ""}`}
            onMouseDown={(ev) => { ev.preventDefault(); go(searchPath({ q: q.trim() })); }}>All results for “{q.trim()}” →</li>
        </ul>
      )}
    </form>
  );
}

/** Ctrl+K (or ⌘K): jump to any page or object by name; recently viewed objects first. A
 * dialog: Layout puts the page behind it out of reach while it is open, Escape closes it
 * wherever focus is, and focus goes back to where it was. */
export interface PaletteRow { key: string; label: string; kind: string; to?: string; run?: () => void; stack?: string }

/** A followed item as a Go to row ("Followed" before its kind), or nothing when it is gone
 * (an object, a domain or a data product no longer in the catalog). @internal exported for tests */
export function paletteFollowRow(id: string, catalog: Catalog): PaletteRow | undefined {
  const t = followTarget(catalog, id);
  if (t.missing) return undefined;
  if (t.kind === "domain") return { key: `follow:${id}`, to: t.to, label: t.label, kind: "Followed · Domain" };
  if (t.kind === "product") return { key: `follow:${id}`, to: t.to, label: t.label, kind: "Followed · Data product" };
  const e = t.entity!;
  return { key: e.id, to: t.to, label: e.displayName ?? e.name, kind: `Followed · ${typeLabel(e.type)}`, stack: e.instance };
}

/** The stack after each object row whose type and name another row shares (main on acme and
 * on acme-stg), so the options read apart. */
function tagRepeats(rows: PaletteRow[]): PaletteRow[] {
  const seen = new Map<string, number>();
  for (const r of rows) if (r.stack !== undefined) seen.set(`${r.kind}|${r.label}`, (seen.get(`${r.kind}|${r.label}`) ?? 0) + 1);
  return rows.map((r) => (r.stack !== undefined && (seen.get(`${r.kind}|${r.label}`) ?? 0) < 2 ? { ...r, stack: undefined } : r));
}

export function CommandPalette({ open, setOpen, search, byId, catalog }: {
  open: boolean; setOpen: (open: boolean) => void; search?: EntitySearch; byId?: Map<string, Entity>; catalog?: Catalog;
}) {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const navigate = useNavigate();
  const listId = useId();
  const indexReady = useSearchReady(search);
  const opener = useRef<Element | null>(null);
  const isOpen = useRef(open);
  isOpen.current = open;
  useEffect(() => {
    const show = () => { opener.current = document.activeElement; setQ(""); setSel(0); setOpen(true); };
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (isPaletteKey(e)) {
        e.preventDefault();
        if (isOpen.current) setOpen(false);
        else show();
      } else if (e.key === "Escape" && isOpen.current) {
        e.preventDefault();
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("delvecat:palette", show);
    return () => { window.removeEventListener("keydown", onKey); window.removeEventListener("delvecat:palette", show); };
  }, [setOpen]);
  // Closed: back to where it was opened from (the page is reachable again by now).
  useEffect(() => {
    if (open) return;
    const el = opener.current;
    opener.current = null;
    if (el instanceof HTMLElement && el.isConnected) el.focus();
  }, [open]);
  const [typed, flush] = useSettled(q.trim().toLowerCase(), suggestDelay(search));
  const rowsFor = (t: string) => {
    const pages: PaletteRow[] = ALL_PAGES.filter((p) => !t || p.label.toLowerCase().includes(t) || p.hint.toLowerCase().includes(t) || !!p.keywords?.includes(t))
      .map((p) => ({ key: `page:${p.to}`, to: p.to, label: p.label, kind: "Page" }));
    // Settings as commands: only once something is typed, so pages stay first.
    const commands: PaletteRow[] = t.length >= 2
      ? matchThemeCommands(t)
        .map((c) => ({ key: `theme:${c.choice}`, label: c.label, kind: "Setting", run: () => chooseTheme(c.choice) }))
      : [];
    const objects: Entity[] = t.length >= 2 && search
      ? search.suggest(t, 12)
      : recentIds().map((id) => byId?.get(id)).filter((e): e is Entity => !!e).slice(0, 8);
    // Nothing typed: what is followed, then the objects viewed last. Typed: followed items
    // whose name matches.
    const followed: PaletteRow[] = catalog ? followedIds().map((id) => paletteFollowRow(id, catalog)).filter((r): r is PaletteRow => !!r && (!t || r.label.toLowerCase().includes(t))).slice(0, t ? 4 : 6) : [];
    const followedKeys = new Set(followed.map((r) => r.key));
    return tagRepeats([...commands, ...pages.slice(0, t ? 6 : 4), ...followed, ...objects.filter((e) => !followedKeys.has(e.id)).map((e) => ({ key: e.id, to: entityPath(e.id), label: name(e), kind: typeLabel(e.type), stack: e.instance }))]);
  };
  // Worked out again each time it opens: the objects viewed since then come first.
  const rows = useMemo(() => rowsFor(typed), [typed, search, byId, catalog, indexReady, open]); // eslint-disable-line react-hooks/exhaustive-deps
  // The choice stays on a row when the rows get fewer (more typed, the index ready).
  const cur = clampIndex(sel, rows.length);
  const dialog = useRef<HTMLDivElement>(null);
  // The chosen row stays in view while the arrows move past the rows shown.
  useEffect(() => {
    if (!open) return;
    dialog.current?.querySelector<HTMLElement>('[role="option"][aria-selected="true"]')?.scrollIntoView?.({ block: "nearest" });
  }, [open, cur, rows]);
  if (!open) return null;
  const pending = typed !== q.trim().toLowerCase();
  const go = (r: PaletteRow) => { setOpen(false); if (r.run) r.run(); else if (r.to) navigate(r.to); };
  const optionId = (i: number) => `${listId}-${i}`;
  return (
    <div className="palette-backdrop" onMouseDown={() => setOpen(false)}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Go to" ref={dialog} onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => { if (e.key === "Tab" && dialog.current) trapTab(e, dialog.current); }}>
        <input
          autoFocus
          type="text"
          placeholder="Go to a page or object…"
          value={q}
          role="combobox"
          aria-label="Go to a page or object"
          aria-autocomplete="list"
          aria-expanded={rows.length > 0}
          aria-controls={rows.length ? listId : undefined}
          aria-activedescendant={rows[cur] ? optionId(cur) : undefined}
          onChange={(e) => { setQ(e.target.value); setSel(0); }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              if (pending) { flush(); setSel(0); return; }
              setSel((s) => {
                const at = clampIndex(s, rows.length);
                return e.key === "ArrowDown" ? Math.min(at + 1, rows.length - 1) : Math.max(at - 1, 0);
              });
            } else if (e.key === "Enter") {
              // Typed faster than the pause: go where the text typed now leads.
              const now = pending ? rowsFor(q.trim().toLowerCase()) : rows;
              if (now[pending ? 0 : cur]) go(now[pending ? 0 : cur]);
            }
          }}
        />
        {rows.length ? (
          <ul className="palette-list" role="listbox" tabIndex={-1} id={listId} aria-label="Pages and objects">
            {rows.map((r, i) => (
              <li key={r.key} id={optionId(i)} role="option" aria-selected={i === cur} className={i === cur ? "selected" : undefined}
                onMouseEnter={() => setSel(i)} onMouseDown={(e) => { e.preventDefault(); go(r); }}>
                <span className="type-tag">{r.kind}</span> {r.label}{r.stack && <span className="stack-tag"><span className="visually-hidden">on </span>{r.stack}</span>}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted palette-empty">Nothing matches.</p>
        )}
        <p className="muted small palette-foot">{q.trim() ? "Pages, then matching objects." : "Pages, what you follow, then the objects you viewed last."} <Link to={searchPath({ q: q.trim() })} onClick={() => setOpen(false)}>Search everything</Link> · Esc to close</p>
      </div>
    </div>
  );
}

/** An index kept within a list of ``n`` items (0 for an empty one). */
export const clampIndex = (i: number, n: number) => Math.max(0, Math.min(i, n - 1));

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Tab and Shift+Tab go round the elements of a dialog instead of leaving it. */
export function trapTab(e: { shiftKey: boolean; preventDefault: () => void }, box: HTMLElement) {
  const els = [...box.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => !el.hidden);
  if (!els.length) return;
  const first = els[0];
  const last = els[els.length - 1];
  const at = document.activeElement;
  if (e.shiftKey && (at === first || !box.contains(at))) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (at === last || !box.contains(at))) { e.preventDefault(); first.focus(); }
}
