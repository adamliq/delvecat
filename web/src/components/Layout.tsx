import { useEffect, useMemo, useRef, useState, type ChangeEvent, type ReactNode, type RefObject } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { CommandPalette, Menu, SearchBox, useNarrow } from "./NavParts";
import { ADMIN, ago, changesSeen, HELP, markChangesSeen, menuOf, MENUS, oldestMeasured, STALE_DAYS } from "../lib/nav";
import { useCatalogState } from "../lib/CatalogContext";
import { countFindings } from "../lib/findings";
import { canBuild } from "../lib/splunkBuild";
import { IN_SPLUNK, splunkHomeUrl } from "../lib/splunkSource";
import { bundleOverride } from "../lib/catalog";
import { delvecatIdentity } from "../lib/delvecatIdentity";
import { applyTheme, chooseTheme, savedTheme, type ThemeChoice } from "../lib/theme";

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
  const { state, openFiles, full, scope, setScope } = useCatalogState();
  const navigate = useNavigate();
  const location = useLocation();
  const ready = state.status === "ready" ? state : null;
  const findingCount = useMemo(() => (ready ? countFindings(ready.catalog.entities) : 0), [ready]);
  const criticalCount = useMemo(
    () => (ready ? ready.catalog.entities.filter((e) => e.health?.status === "critical").length : 0),
    [ready],
  );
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
  // page, and screen readers announce it.
  useEffect(() => {
    const el = main.current;
    if (!el) return;
    const sync = () => {
      const h1 = el.querySelector("h1")?.textContent?.trim();
      const title = h1 ? `${h1} · Licoryx Delvecat` : "Licoryx Delvecat";
      if (document.title !== title) document.title = title;
    };
    sync();
    const watch = new MutationObserver(sync);
    watch.observe(el, { childList: true, subtree: true, characterData: true });
    return () => watch.disconnect();
  }, []);
  // On going to another page (not on a filter change, which keeps the query's path), focus
  // its heading, so keyboard and screen reader users start there instead of at the top.
  const firstPath = useRef(true);
  useEffect(() => {
    if (firstPath.current) { firstPath.current = false; return; }
    let tries = 0;
    const go = () => {
      const h1 = main.current?.querySelector<HTMLElement>("h1");
      if (!h1) { if (++tries < 40) setTimeout(go, 50); return; }
      // Something on the new page already took focus (a search box with autofocus): keep it.
      if (document.activeElement && document.activeElement !== document.body && main.current?.contains(document.activeElement)) return;
      if (!h1.hasAttribute("tabindex")) h1.setAttribute("tabindex", "-1");
      h1.focus({ preventScroll: true });
    };
    go();
  }, [location.pathname]);

  const fileInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const onPick = (e: ChangeEvent<HTMLInputElement>) => {
    const files = [...(e.target.files ?? [])];
    e.target.value = "";
    if (files.length) void openFiles(files).then(() => navigate("/"));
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
          <span className="logo" aria-hidden>LD</span> Licoryx Delvecat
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
              badge={m.id === "quality" ? badge(findingCount, "findings need attention") : undefined}
              items={m.items.map((i) => ({
                ...i,
                badge: i.to === "/findings" ? badge(findingCount, "findings")
                  : i.to === "/health" ? badge(criticalCount, "critical", " nav-badge-critical")
                  : i.to === "/changes" && newBuild ? badge(changeCount, "changes in a new build", " nav-badge-new")
                  : undefined,
              }))}
            />
          ))}
          <NavLink to={HELP.to} className="nav-link">{HELP.label}</NavLink>
        </nav>
        <SearchBox search={ready?.search} />
        <button type="button" className="btn btn-small palette-button" title="Go to a page or object by name (Ctrl+K)" aria-label="Go to a page or object (Ctrl+K)" onClick={() => window.dispatchEvent(new Event("delvecat:palette"))}>
          Go to… <kbd>Ctrl K</kbd>
        </button>
        {allInstances.length > 1 && (
          <label className="stack-pick">
            <span className="visually-hidden">Stack</span>
            <select value={scope} aria-label="Show one stack" title={`${allInstances.length} stacks in this catalog`} onChange={(e) => setScope(e.target.value)}>
              <option value="">All stacks</option>
              {allInstances.map((i) => <option key={i.id} value={i.id}>{i.name ?? i.id}</option>)}
            </select>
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
        {bundle && (
          <Link to="/changes" className={`freshness${newBuild ? " is-new" : ""}`} title={`Built ${new Date(bundle.generatedAt).toLocaleString()}${newBuild ? ": new since you last looked at Changes" : ""}`}>
            {newBuild && <span className="dot" aria-hidden />}Built {ago(bundle.generatedAt)}
          </Link>
        )}
        {bundle && (() => {
          const old = oldestMeasured(bundle);
          return old && (
            <span className={`freshness${old.days > STALE_DAYS ? " is-stale" : ""}`} title={`${old.stack} was measured on ${new Date(old.at).toLocaleString()}, ${old.days} days before this build: its figures are that old.`}>
              {old.days > STALE_DAYS && <span aria-hidden>⚠ </span>}measured {ago(old.at)}
            </span>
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
            {builder && <Menu label="Admin" items={ADMIN.filter((i) => i.to !== "/build")} active={section === "admin"} align="right" />}
            <a className="btn" href={splunkHomeUrl()} title="Back to Splunk's home page">
              Splunk
            </a>
          </div>
        ) : (
          <div className="open-buttons">
            <LoadMenu onFile={() => fileInput.current?.click()} onFolder={() => folderInput.current?.click()} />
          </div>
        )}
        <input ref={fileInput} type="file" accept="application/json,.json" multiple hidden onChange={onPick} />
        <input ref={folderInput} type="file" hidden onChange={onPick} />
      </header>
      <CommandPalette open={paletteOpen} setOpen={setPaletteOpen} search={ready?.search} byId={ready?.catalog.byId} />
      <main className="content" id="main" ref={main} tabIndex={-1} inert={sheet || paletteOpen}><BundleBanner />{children}</main>
      <footer className="footer" inert={sheet || paletteOpen}>
        <label className="theme-pick" title="Also in Go to (Ctrl+K): type theme">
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

/** Outside Splunk: open a catalog from this computer (read in the browser, never uploaded). */
function LoadMenu({ onFile, onFolder }: { onFile: () => void; onFolder: () => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const pick = (fn: () => void) => { setOpen(false); fn(); };
  // Escape closes it and returns to the button, as the bar's menus do (not to the page).
  return (
    <div className="menu" ref={ref} onKeyDown={(e) => { if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); button.current?.focus(); } }}>
      <button ref={button} type="button" className="btn" aria-haspopup="true" aria-expanded={open} onClick={() => setOpen(!open)}>Load catalog ▾</button>
      {open && (
        <div className="menu-panel menu-right" role="menu">
          <button type="button" role="menuitem" className="menu-item" onClick={() => pick(onFile)}>
            <span className="menu-item-label">Open file</span>
            <span className="menu-item-hint">A catalog.json bundle from your computer. Read in the browser, never uploaded.</span>
          </button>
          <button type="button" role="menuitem" className="menu-item" onClick={() => pick(onFolder)}>
            <span className="menu-item-label">Open folder</span>
            <span className="menu-item-hint">A sharded bundle folder (catalog.json, entities/, edges.json).</span>
          </button>
        </div>
      )}
    </div>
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
 * the thirty-odd tables. */
function useScrollRegions(root: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const el = root.current;
    if (!el || typeof MutationObserver === "undefined") return;
    let frame = 0;
    const check = () => {
      frame = 0;
      const names = new Map<string, number>();
      for (const box of el.querySelectorAll<HTMLElement>("[data-scroll-stop]")) names.set(box.getAttribute("aria-label") ?? "", 1);
      for (const box of el.querySelectorAll<HTMLElement>(".table-wrap, .access-scroll")) {
        const scrolls = box.scrollWidth > box.clientWidth + 1 || box.scrollHeight > box.clientHeight + 1;
        const ours = box.dataset.scrollStop === "1";
        if (scrolls && !box.hasAttribute("tabindex")) {
          box.tabIndex = 0;
          box.setAttribute("role", "region");
          // Named by its caption, else the heading of its section; each name once on the page.
          const caption = box.querySelector("caption")?.textContent?.trim();
          const heading = box.closest("section, [role=tabpanel], .card")?.querySelector("h2, h3, h4")?.textContent?.trim();
          let name = caption || (heading ? `${heading}: table` : "Table");
          const n = names.get(name);
          names.set(name, (n ?? 0) + 1);
          if (n) name = `${name} ${n + 1}`;
          box.setAttribute("aria-label", name);
          box.dataset.scrollStop = "1";
        } else if (!scrolls && ours) {
          box.removeAttribute("tabindex");
          box.removeAttribute("role");
          box.removeAttribute("aria-label");
          delete box.dataset.scrollStop;
        }
      }
      // A row of tabs that scrolls (on phones): the chosen tab in view when it changes, and a
      // fade at the right edge while more tabs are off to the side.
      for (const row of el.querySelectorAll<HTMLElement>(".tabs")) {
        const active = row.querySelector<HTMLElement>('[aria-selected="true"]');
        if (active && row.dataset.shown !== active.id + active.textContent) {
          row.dataset.shown = active.id + active.textContent;
          const left = active.offsetLeft - row.offsetLeft;
          if (left < row.scrollLeft || left + active.offsetWidth > row.scrollLeft + row.clientWidth) row.scrollLeft = Math.max(0, left - 24);
        }
        row.classList.toggle("more-right", row.scrollLeft + row.clientWidth < row.scrollWidth - 2);
      }
    };
    const soon = () => { if (!frame) frame = requestAnimationFrame(check); };
    const mo = new MutationObserver(soon);
    mo.observe(el, { childList: true, subtree: true, attributes: true, attributeFilter: ["aria-selected"] });
    window.addEventListener("resize", soon);
    el.addEventListener("scroll", soon, true);
    soon();
    return () => { mo.disconnect(); window.removeEventListener("resize", soon); el.removeEventListener("scroll", soon, true); if (frame) cancelAnimationFrame(frame); };
  }, [root]);
}
