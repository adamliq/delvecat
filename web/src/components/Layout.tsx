import icon from "../assets/delvecat-icon.png";
import { byLabel } from "../lib/alpha";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ChangeEvent, type ReactNode, type RefObject } from "react";
import { Link, NavLink, useLocation, useNavigate, useNavigationType } from "react-router-dom";
import { ScopeBanner, stackPickTitle } from "./ScopeBanner";
import { startsAtTop } from "../lib/scrollTop";
import { CommandPalette, Menu, SearchBox, useNarrow } from "./NavParts";
import { ADMIN, ago, changesSeen, HELP_MENU, markChangesSeen, menuOf, MENUS, oldestMeasured, STALE_DAYS } from "../lib/nav";
import { useCatalogState } from "../lib/CatalogContext";
import { menuCountSteps } from "../lib/findings";
import { useSliced } from "../lib/sliced";
import { canBuild } from "../lib/splunkBuild";
import { IN_SPLUNK, splunkHomeUrl } from "../lib/splunkSource";
import { bundleOverride } from "../lib/catalog";
import { delvecatIdentity } from "../lib/delvecatIdentity";
import { applyTheme, chooseTheme, savedTheme, type ThemeChoice } from "../lib/theme";
import { isMac, paletteKeyLabel } from "../lib/keys";
import { titleFor, useNow, whenHeading } from "../lib/pageHeading";

export function Layout({ children }: { children: ReactNode }) {
  const header = useRef<HTMLElement>(null);
  const [theme, setTheme] = useState<ThemeChoice>(savedTheme);
  useEffect(() => { void applyTheme(); }, []);
  // A theme chosen in the Go to palette shows in the footer's select too.
  useEffect(() => {
    const on = (e: Event) => setTheme((e as CustomEvent<ThemeChoice>).detail);
    window.addEventListener("delvecat:theme", on);
    return () => window.removeEventListener("delvecat:theme", on);
  }, []);
  // The header's height, for what sticks below it ("On this page", table headers).
  useEffect(() => {
    const el = header.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const set = () => document.documentElement.style.setProperty("--header-h", `${Math.ceil(el.getBoundingClientRect().height)}px`);
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const { state, openFiles, full, scope, setScope, switching, openError, dismissOpenError } = useCatalogState();
  const navigate = useNavigate();
  const location = useLocation();
  const ready = state.status === "ready" ? state : null;
  // Counted a slice at a time on large catalogs (the menu shows them once known).
  const menuCounts = useSliced(() => menuCountSteps(ready?.catalog.entities ?? []), [ready]);
  const findingCount = menuCounts?.findings ?? 0;
  const criticalCount = menuCounts?.critical ?? 0;
  const bundle = ready?.catalog.bundle;
  const changes = bundle?.changes;
  const changeCount = changes ? changes.added.length + changes.modified.length + changes.removed.length : 0;
  // A build published since the viewer last opened Changes.
  const [seen, setSeen] = useState(changesSeen);
  useEffect(() => {
    if (location.pathname === "/changes" && bundle) { markChangesSeen(bundle.generatedAt); setSeen(bundle.generatedAt); }
  }, [location.pathname, bundle]);
  const newBuild = !!bundle && !!changes && seen !== bundle.generatedAt && changeCount > 0;
  const [menuOpen, setMenuOpen] = useState(false); // small screens
  // Any navigation closes it, also to the page already open (same path: a new location key),
  // and going back or forward (R-57), whatever the history entry holds.
  useEffect(() => setMenuOpen(false), [location.key, location.pathname, location.search]);
  useEffect(() => {
    const close = () => setMenuOpen(false);
    window.addEventListener("popstate", close);
    window.addEventListener("hashchange", close);
    return () => { window.removeEventListener("popstate", close); window.removeEventListener("hashchange", close); };
  }, []);
  const narrow = useNarrow();
  const toggle = useRef<HTMLButtonElement>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  // The small-screen Menu sheet covers the page: while it is open the page behind is out of
  // reach (inert: no Tab stops, no clicks), Escape or a tap outside it closes it.
  const sheet = menuOpen && narrow;
  useEffect(() => {
    if (!sheet || paletteOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { setMenuOpen(false); toggle.current?.focus(); } };
    const onDown = (e: PointerEvent) => { if (!header.current?.contains(e.target as Node)) setMenuOpen(false); };
    window.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onDown);
    return () => { window.removeEventListener("keydown", onKey); document.removeEventListener("pointerdown", onDown); };
  }, [sheet, paletteOpen]);
  const main = useRef<HTMLElement>(null);
  useScrollRegions(main);

  // The tab title follows the page's heading: browser tabs, history and bookmarks name the
  // page, and screen readers announce it. Looked up when the page or the catalog changes
  // (once the heading is there), then only the heading itself is watched for its text.
  useEffect(() => {
    const el = main.current;
    if (!el) return;
    const sync = (h1: Element | null) => {
      const title = titleFor(h1?.textContent);
      if (document.title !== title) document.title = title;
    };
    let stopWait = () => {};
    let h1Watch: MutationObserver | null = null;
    const follow = () => {
      h1Watch?.disconnect();
      h1Watch = null;
      sync(el.querySelector("h1"));
      stopWait = whenHeading(el, (h1) => {
        sync(h1);
        if (typeof MutationObserver === "undefined") return;
        h1Watch = new MutationObserver(() => {
          // The heading replaced by another (its parent's children changed): follow that one.
          if (!h1.isConnected || el.querySelector("h1") !== h1) follow();
          else sync(h1);
        });
        h1Watch.observe(h1, { childList: true, subtree: true, characterData: true });
        if (h1.parentElement) h1Watch.observe(h1.parentElement, { childList: true });
      });
    };
    follow();
    // Once more after the frame is drawn: a page that sets its heading in an effect.
    const frame = requestAnimationFrame(() => sync(el.querySelector("h1")));
    return () => { stopWait(); h1Watch?.disconnect(); cancelAnimationFrame(frame); };
  }, [location.pathname, location.search, state]);
  // A link to another page starts at its top. A layout effect: it runs before the new page's
  // useEffect and requestAnimationFrame callbacks, so a page that scrolls to a part of itself
  // (a section, a row) from those still wins. Not before its own layout effects (React runs a
  // child's before its parent's): a page must not scroll from useLayoutEffect.
  const navType = useNavigationType();
  const lastPath = useRef<string | undefined>(undefined);
  useLayoutEffect(() => {
    if (startsAtTop(lastPath.current, location.pathname, navType)) window.scrollTo(0, 0);
    lastPath.current = location.pathname;
  }, [location.pathname, navType]);
  // On going to another page (not on a filter change, which keeps the query's path), focus
  // its heading, so keyboard and screen reader users start there instead of at the top.
  // Only while focus is nowhere in particular (the page) or still on what was used to go
  // there: never taken from the search box or anything else chosen while the page loads.
  const firstPath = useRef(true);
  useEffect(() => {
    if (firstPath.current) { firstPath.current = false; return; }
    const el = main.current;
    if (!el) return;
    const from = document.activeElement;
    const typingIn = (a: Element | null) => !!a && (a.tagName === "INPUT" || a.tagName === "TEXTAREA" || a.tagName === "SELECT" || (a as HTMLElement).isContentEditable);
    const focusHeading = (h1: HTMLElement) => {
      if (!h1.hasAttribute("tabindex")) h1.setAttribute("tabindex", "-1");
      h1.focus({ preventScroll: true });
    };
    let watch: MutationObserver | null = null;
    let stopWatch = 0;
    const stop = whenHeading(el, (h1) => {
      const a = document.activeElement;
      const free = !a || a === document.body || a === el || (a === from && !typingIn(a));
      if (!free) return;
      focusHeading(h1);
      // A page that shows a "Loading…" heading first replaces it a moment later: focus
      // follows to the new heading rather than falling to the page.
      if (typeof MutationObserver === "undefined") return;
      let current: HTMLElement = h1;
      watch = new MutationObserver(() => {
        if (current.isConnected) return;
        const next = el.querySelector<HTMLElement>("h1");
        const at = document.activeElement;
        if (next && (!at || at === document.body || at === el)) { current = next; focusHeading(next); }
      });
      watch.observe(el, { childList: true, subtree: true });
      stopWatch = window.setTimeout(() => watch?.disconnect(), 10_000);
    });
    return () => { stop(); watch?.disconnect(); clearTimeout(stopWatch); };
  }, [location.pathname]);
  // "Built 3 min ago" stays true while the page stays open.
  const now = useNow(60_000);
  const mac = useMemo(() => isMac(), []);

  const fileInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  // While files are read, Load catalog waits (no second pick on top); the home page shows
  // only once the catalog opened, not after a failure or a newer load.
  const [opening, setOpening] = useState(false);
  const onPick = (e: ChangeEvent<HTMLInputElement>) => {
    const files = [...(e.target.files ?? [])];
    e.target.value = "";
    if (!files.length) return;
    setOpening(true);
    void openFiles(files)
      .then((ok) => { if (ok) navigate("/"); })
      .finally(() => setOpening(false));
  };

  // The Build button is for those who may build (delvecat_publisher, admins).
  const [builder, setBuilder] = useState(false);
  useEffect(() => {
    if (IN_SPLUNK) void canBuild().then(setBuilder);
  }, []);

  useEffect(() => {
    // React does not type the non-standard directory picker attribute.
    folderInput.current?.setAttribute("webkitdirectory", "");
  }, []);

  const section = menuOf(location.pathname);
  // The number shows; screen readers hear what it counts ("17 findings need attention").
  const badge = (n: number, label: string, cls = "") =>
    n > 0 ? (
      <span className={`nav-badge${cls}`} title={`${n.toLocaleString()} ${label}`}>
        <span aria-hidden>{n > 999 ? "999+" : n}</span>
        <span className="visually-hidden"> ({n.toLocaleString()} {label})</span>
      </span>
    ) : null;
  const allInstances = full.status === "ready" ? full.catalog.bundle.instances : [];

  return (
    <div className="shell">
      <header className={`topbar${menuOpen ? " menu-open" : ""}`} ref={header} inert={paletteOpen}
        onClick={(e) => { if (menuOpen && (e.target as Element).closest("a")) setMenuOpen(false); }}>
        {/* Inside the header, so every part of the page is in a landmark. */}
        <a href="#" className="skip-link" inert={sheet} onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>Skip to content</a>
        <Link to="/" className="brand">
          <img className="logo" src={icon} width={26} height={26} alt="" /> Licoryx Delvecat
        </Link>
        <button ref={toggle} type="button" className="menu-toggle btn" aria-expanded={menuOpen} aria-controls="main-nav" onClick={() => setMenuOpen(!menuOpen)}>
          {menuOpen ? "Close" : "Menu"}
        </button>
        <nav className="nav" id="main-nav" aria-label="Main">
          {MENUS.map((m) => (
            <Menu
              key={m.id}
              label={m.label}
              flat={narrow}
              active={section === m.id}
              // One count on the menu: critical objects (red) when any, else the findings to look at.
              badge={m.id === "quality" ? (criticalCount ? badge(criticalCount, "critical objects", " nav-badge-critical") : badge(findingCount, "findings")) : undefined}
              items={m.items.map((i) => ({
                ...i,
                badge: i.to === "/findings" ? badge(findingCount, "findings")
                  : i.to === "/health" ? badge(criticalCount, "critical objects", " nav-badge-critical")
                  : i.to === "/changes" && newBuild ? badge(changeCount, "changes in a new build", " nav-badge-new")
                  : undefined,
              }))}
            />
          ))}
          <Menu label={HELP_MENU.label} flat={narrow} active={section === HELP_MENU.id} items={HELP_MENU.items} />
          {/* On phones Admin is one more fold of the Menu sheet, with Build in it. */}
          {narrow && IN_SPLUNK && builder && <Menu label="Admin" flat items={ADMIN} active={section === "admin"} />}
        </nav>
        <SearchBox search={ready?.search} />
        {/* One box finds pages and objects; Go to (Ctrl K or ⌘ K) is its keyboard twin. */}
        {allInstances.length > 1 && (
          <label className="stack-pick">
            <span className="visually-hidden">Stack</span>
            <select value={switching || scope} aria-label="Show one stack" title={stackPickTitle(switching || scope, allInstances)} onChange={(e) => setScope(e.target.value)}>
              <option value="">All stacks</option>
              {byLabel(allInstances, (i) => i.name ?? i.id).map((i) => <option key={i.id} value={i.id}>{i.name ?? i.id}</option>)}
            </select>
            <span className="muted small" role="status">{switching ? "Switching stack…" : ""}</span>
          </label>
        )}
        {(() => {
          // This Delvecat's role and host name, as the last build here set them.
          const me = delvecatIdentity(allInstances);
          return me && (
            <span className="delvecat-identity" title={`This Delvecat${me.role ? ` is the ${me.role}` : ""}${me.hostName ? ` on ${me.hostName}` : ""} (set on the Build page)`}>
              {me.role && <span className={`role ${me.role}`}>{me.role === "master" ? "Master" : "Slave"}</span>}
              {me.hostName && <span className="host">{me.hostName}</span>}
            </span>
          );
        })()}
        {bundle && (() => {
          // One status chip: when the catalog was built and, when older, how old its data is.
          const old = oldestMeasured(bundle);
          const stale = old && old.days > STALE_DAYS;
          const title = [
            `Built ${new Date(bundle.generatedAt).toLocaleString()}${newBuild ? ": new since you last looked at Changes" : ""}`,
            old ? `${old.stack} was measured on ${new Date(old.at).toLocaleString()}, ${old.days} days before this build: its figures are that old.` : "",
          ].filter(Boolean).join("\n");
          return (
            <Link to="/changes" className={`freshness${newBuild ? " is-new" : ""}`} title={title}>
              <span className="fresh-built">{newBuild && <span className="dot" aria-hidden />}Built {ago(bundle.generatedAt, now)}</span>
              {old && (
                <span className={`fresh-stale${stale ? " is-stale" : ""}`}>
                  <span className="fresh-sep" aria-hidden> · </span>{stale && <span aria-hidden>⚠ </span>}data {old.days} days old
                </span>
              )}
            </Link>
          );
        })()}

        {IN_SPLUNK ? (
          // In the Splunk app the catalog comes from Splunk; this is the way back.
          <div className="open-buttons">
            {builder && (
              <NavLink className="btn" to="/build" title="Build the catalog of this Splunk now">
                Build
              </NavLink>
            )}
            {/* Build has its own button; the Admin menu holds the rest. */}
            {/* A dropdown even on phones: it sits in the header bar, not in the folded menu sheet. */}
            {builder && !narrow && <Menu label="Admin" items={ADMIN.filter((i) => i.to !== "/build")} active={section === "admin" && location.pathname !== "/build"} align="right" />}
            <a className="btn" href={splunkHomeUrl()} title="Back to Splunk's home page">
              Splunk
            </a>
          </div>
        ) : (
          <div className="open-buttons">
            <LoadMenu busy={opening} onFile={() => fileInput.current?.click()} onFolder={() => folderInput.current?.click()} />
          </div>
        )}
        <input ref={fileInput} type="file" accept="application/json,.json" multiple hidden onChange={onPick} />
        <input ref={folderInput} type="file" hidden onChange={onPick} />
      </header>
      <CommandPalette open={paletteOpen} setOpen={setPaletteOpen} search={ready?.search} byId={ready?.catalog.byId} catalog={ready?.catalog} />
      <main className="content" id="main" ref={main} tabIndex={-1} inert={sheet || paletteOpen}>
        <BundleBanner />
        <ScopeBanner scope={scope} instances={allInstances} onShowAll={() => setScope("")} />
        {openError && (
          <div className="banner banner-error" role="alert">
            <strong>Could not open that catalog.</strong> {openError} The catalog shown before is still open.{" "}
            <button type="button" className="link-btn" onClick={dismissOpenError}>Dismiss</button>
          </div>
        )}
        {children}
      </main>
      <footer className="footer" inert={sheet || paletteOpen}>
        <label className="theme-pick" title={`Also in Go to (${paletteKeyLabel(mac)}): type theme`}>
          Theme{" "}
          <select value={theme} aria-label="Theme" onChange={(e) => { const t = e.target.value as ThemeChoice; setTheme(t); chooseTheme(t); }}>
            <option value="auto">{IN_SPLUNK ? "Automatic (as Splunk)" : "Automatic (as the system)"}</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </label>
        {state.status === "ready" && (
          <>
            Bundle generated {new Date(state.catalog.bundle.generatedAt).toLocaleString()} · source{" "}
            <code>{state.origin}</code> · read-only snapshot
            {state.catalog.bundle.mergedFrom && <> · merged from {state.catalog.bundle.mergedFrom.length} bundles</>}
            {state.catalog.bundle.redaction && (
              <> · <strong>redacted ({String(state.catalog.bundle.redaction.profile)} profile)</strong>: user and host names are pseudonyms</>
            )}
          </>
        )}
      </footer>
    </div>
  );
}

/** Outside Splunk: open a catalog from this computer (read in the browser, never uploaded).
 * A menu like the bar's (arrows, Home, End, Escape); while a catalog is being opened it waits. */
function LoadMenu({ onFile, onFolder, busy }: { onFile: () => void; onFolder: () => void; busy: boolean }) {
  return (
    <Menu label={busy ? "Opening…" : "Load catalog"} busy={busy} buttonClassName="btn" align="right" items={[
      { key: "file", label: "Open file", hint: "A catalog.json bundle from your computer. Read in the browser, never uploaded.", onSelect: onFile },
      { key: "folder", label: "Open folder", hint: "A sharded bundle folder (catalog.json, entities/, edges.json).", onSelect: onFolder },
    ]} />
  );
}

/** Says when the page shows a catalog named in its address (?bundle=) instead of the one
 * published to this Splunk, and when an address named one from elsewhere (ignored). */
function BundleBanner() {
  const o = bundleOverride();
  if (o.refused) return <p className="banner banner-warn" role="alert">This link named a catalog on another site (<code>{o.refused.slice(0, 120)}</code>). It was ignored: only catalogs on this site are opened from a link.</p>;
  if (o.url && IN_SPLUNK) return <p className="banner banner-warn" role="alert"><strong>Not this Splunk&apos;s catalog.</strong> This page shows <code>{o.url.slice(0, 120)}</code>, named in its address, instead of the catalog published here. <a href={window.location.pathname + window.location.hash}>Show the published catalog</a>.</p>;
  return null;
}

/** Tables and other boxes that scroll sideways (on a phone, most wide tables) can be reached
 * and scrolled from the keyboard: each one that overflows gets a tab stop and a name, and
 * loses them again when it no longer overflows. Watched in one place rather than in each of
 * the thirty-odd tables: the boxes are collected again a moment after the page changes, and
 * each is measured only when it or its content changes size (a ResizeObserver), not on
 * every scroll. */
/** The nearest heading above an element in reading order (a sibling's or an ancestor's). */
function headingBefore(el: Element): string | undefined {
  for (let n: Element | null = el; n; n = n.parentElement) {
    for (let p = n.previousElementSibling; p; p = p.previousElementSibling) {
      const h = p.matches("h1, h2, h3, h4") ? p : [...p.querySelectorAll("h1, h2, h3, h4")].pop();
      const t = h?.textContent?.trim();
      if (t) return t;
    }
  }
  return undefined;
}

function useScrollRegions(root: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const el = root.current;
    if (!el || typeof MutationObserver === "undefined") return;
    const boxes = new Map<HTMLElement, Element | null>(); // box → the content observed in it
    const rows = new Set<HTMLElement>();
    const owner = new Map<Element, HTMLElement>(); // observed element → its box or row

    const checkBox = (box: HTMLElement) => {
      const scrolls = box.scrollWidth > box.clientWidth + 1 || box.scrollHeight > box.clientHeight + 1;
      const ours = box.dataset.scrollStop === "1";
      if (scrolls && !box.hasAttribute("tabindex")) {
        const names = new Set([...el.querySelectorAll<HTMLElement>("[data-scroll-stop]")].map((b) => b.getAttribute("aria-label") ?? ""));
        box.tabIndex = 0;
        box.setAttribute("role", "region");
        // Named by its caption, else the heading of its section; each name once on the page.
        const caption = box.querySelector("caption")?.textContent?.trim();
        const heading = box.closest("section, [role=tabpanel], .card")?.querySelector("h2, h3, h4")?.textContent?.trim() ?? headingBefore(box);
        const base = caption || (heading ? `${heading}: table` : "Table");
        let name = base;
        for (let k = 2; names.has(name); k++) name = `${base} ${k}`;
        box.setAttribute("aria-label", name);
        box.dataset.scrollStop = "1";
      } else if (!scrolls && ours) {
        box.removeAttribute("tabindex");
        box.removeAttribute("role");
        box.removeAttribute("aria-label");
        delete box.dataset.scrollStop;
      }
      // Fade the edge that has more table beyond it (styles.css), as for a row of tabs: a
      // table cut at the screen's edge does not otherwise show that it scrolls.
      fade(box);
    };
    // A row of tabs that scrolls (on phones): a fade at the right edge while more tabs are
    // off to the side, and the chosen tab in view when it changes.
    const fade = (row: HTMLElement) => {
      row.classList.toggle("more-right", row.scrollLeft + row.clientWidth < row.scrollWidth - 2);
      row.classList.toggle("more-left", row.scrollLeft > 2);
    };
    const onRowScroll = (e: Event) => fade(e.currentTarget as HTMLElement);
    const showActive = (row: HTMLElement) => {
      const active = row.querySelector<HTMLElement>('[aria-selected="true"], [aria-current="page"]');
      if (!active || row.dataset.shown === active.id + active.textContent) return;
      row.dataset.shown = active.id + active.textContent;
      // From the boxes: offsetLeft is relative to the nearest positioned ancestor, which may be inside the row.
      const left = active.getBoundingClientRect().left - row.getBoundingClientRect().left + row.scrollLeft;
      if (left < row.scrollLeft || left + active.offsetWidth > row.scrollLeft + row.clientWidth - 28) row.scrollLeft = Math.max(0, left - 24);
      fade(row);
    };

    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver((entries) => {
      const seen = new Set<HTMLElement>();
      for (const entry of entries) {
        const it = owner.get(entry.target);
        if (!it || seen.has(it)) continue;
        seen.add(it);
        if (rows.has(it)) fade(it);
        else checkBox(it);
      }
    });
    const watch = (target: Element, it: HTMLElement) => { owner.set(target, it); ro?.observe(target); };
    const unwatch = (target: Element | null) => { if (target) { owner.delete(target); ro?.unobserve(target); } };

    let timer: ReturnType<typeof setTimeout> | undefined;
    const collect = () => {
      timer = undefined;
      const nowBoxes = new Set(el.querySelectorAll<HTMLElement>(".table-wrap, .access-scroll"));
      for (const [box, inner] of boxes) {
        if (!nowBoxes.has(box)) { unwatch(box); unwatch(inner); boxes.delete(box); box.removeEventListener("scroll", onRowScroll); }
      }
      for (const box of nowBoxes) {
        const inner = box.firstElementChild;
        if (!boxes.has(box)) { watch(box, box); box.addEventListener("scroll", onRowScroll, { passive: true }); }
        if (boxes.get(box) !== inner) {
          unwatch(boxes.get(box) ?? null);
          if (inner) watch(inner, box); // the content growing inside a box of the same size
          boxes.set(box, inner);
        }
        if (!ro) checkBox(box);
      }
      const nowRows = new Set(el.querySelectorAll<HTMLElement>(".tabs"));
      for (const row of rows) {
        if (!nowRows.has(row)) { unwatch(row); row.removeEventListener("scroll", onRowScroll); rows.delete(row); }
      }
      for (const row of nowRows) {
        if (!rows.has(row)) {
          rows.add(row);
          watch(row, row);
          row.addEventListener("scroll", onRowScroll, { passive: true });
        }
        showActive(row);
        if (!ro) fade(row);
      }
    };
    // After the page has changed (rendering adds many nodes at once): one collection.
    const soon = () => { if (timer === undefined) timer = setTimeout(collect, 80); };
    const mo = new MutationObserver(soon);
    mo.observe(el, { childList: true, subtree: true, attributes: true, attributeFilter: ["aria-selected", "aria-current"] });
    collect();
    return () => {
      mo.disconnect();
      ro?.disconnect();
      clearTimeout(timer);
      for (const row of rows) row.removeEventListener("scroll", onRowScroll);
      for (const box of boxes.keys()) box.removeEventListener("scroll", onRowScroll);
    };
  }, [root]);
}
