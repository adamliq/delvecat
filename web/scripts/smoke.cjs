#!/usr/bin/env node
/**
 * Browser smoke and interaction tests of the web app on the demo catalog, in headless
 * Chromium: every route (scripts/routes.cjs) renders with no error (no error boundary, no
 * uncaught exception, no console error) and passes the accessibility checks (axe-core, in
 * light and dark, every table named, marks still drawn in forced colours); the graphs expand, fold, filter (with the view kept in the address,
 * through reload and back), find paths and draw a Cypher query; the SQL console runs a
 * query; and a hostile catalog (markup in names, data: and javascript: links, objects off
 * the schema) renders as text without breaking any page. Accessibility: every table has a
 * name, the data flow diagram is one Tab stop of boxes named by their counts, and bars,
 * meters and legend keys stay visible in forced colours.
 *
 *   node scripts/smoke.cjs <app url> <dist dir the app is served from>
 *
 * e.g. node scripts/smoke.cjs http://localhost:4173 dist (the demo catalog in dist/catalog).
 * Exits 1 on any failure, listing them. Needs Playwright (require('playwright')) and
 * axe-core (a devDependency). Each step waits for what it checks, not for a fixed time.
 */
const fs = require("node:fs");
const path = require("node:path");
const { chromium, devices } = require("playwright");
const { ROUTES } = require("./routes.cjs");

// axe-core, put into each page for the accessibility checks.
const AXE = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");

const [BASE = "http://localhost:4173", DIST = "dist"] = process.argv.slice(2);
const failures = [];
const check = (ok, what) => { if (!ok) failures.push(what); console.log(`${ok ? "ok  " : "FAIL"} ${what}`); };

// A catalog written to be hostile: the app must show all of it as text.
function hostileCatalog() {
  const i = "evil";
  const ent = (type, name, extra = {}) => ({ id: `${i}:${type}:${name}`, type, name, instance: i, product: "splunk", ...extra });
  return {
    schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "smoke", version: "0" },
    instances: [{ id: i, name: "<img src=x onerror=alert(1)>", kind: "splunkEnterprise" }],
    entities: [
      ent("index", "<script>alert(1)</script>", {
        annotations: { links: [{ url: "javascript:alert(1)", title: "js" }, { url: "data:text/html,<script>alert(1)</script>", title: "data" }, { url: "https://example.com", title: "ok" }] },
        properties: { "__proto__": { polluted: true }, note: "<b>bold</b>" },
      }),
      ent("role", "admin", { properties: "not an object" }),
      { id: `${i}:savedSearch:app/noname`, type: "savedSearch", instance: i, product: "splunk" },
    ],
    edges: [{ from: `${i}:role:admin`, to: `${i}:index:<script>alert(1)</script>`, type: "grantsAccess" }],
  };
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  let errors = [];
  let dialogs = 0;
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("dialog", (d) => { dialogs++; d.dismiss().catch(() => {}); });
  const clean = (what) => { check(errors.length === 0, `${what}: no errors${errors.length ? ` (${errors[0].slice(0, 160)})` : ""}`); errors = []; };
  // Waits for a condition rather than a fixed time (the timeout is only an upper limit): in
  // the page, or (poll) read from here, e.g. the address or a count through a locator.
  const until = (fn, arg, timeout = 15000, p = page) => p.waitForFunction(fn, arg, { timeout, polling: 50 }).then(() => true, () => false);
  const poll = async (fn, timeout = 15000) => {
    for (const end = Date.now() + timeout; ;) {
      if (await fn().catch(() => false)) return true;
      if (Date.now() > end) return false;
      await new Promise((r) => setTimeout(r, 50));
    }
  };
  // The page has drawn: no "Loading…" left in it, then two frames.
  const settled = async (p = page) => {
    await p.waitForFunction(() => ![...document.querySelectorAll("main [role=status]")].some((e) => /^Loading/.test(e.textContent ?? "")), null, { timeout: 60000, polling: 50 });
    await p.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  };
  // A value that has stopped changing (a layout that has finished moving), or the last one.
  const steady = async (read, timeout = 8000) => {
    let last = await read();
    for (const end = Date.now() + timeout; Date.now() < end;) {
      await new Promise((r) => setTimeout(r, 150));
      const now = await read();
      if (JSON.stringify(now) === JSON.stringify(last)) return now;
      last = now;
    }
    return last;
  };
  const go = async (hash, bundle) => {
    await page.goto(`${BASE}/${bundle ? `?bundle=${encodeURIComponent(bundle)}` : ""}#${hash}`);
    await page.waitForSelector("main h1", { timeout: 60000 });
    await settled();
  };

  // Accessibility of the page as drawn: axe-core's rules, with label-in-name (off by default)
  // on, and aria-label on an element that may not have one (which screen readers ignore and
  // axe only reports as needing review) counted as a failure; and every table named.
  const accessible = async (what) => {
    if (!(await page.evaluate(() => !!window.axe))) await page.addScriptTag({ content: AXE });
    const found = await page.evaluate(async () => {
      const res = await window.axe.run(document, { rules: { "label-content-name-mismatch": { enabled: true } }, resultTypes: ["violations", "incomplete"] });
      const nodes = (x) => `${x.nodes.length} × ${x.nodes.slice(0, 2).map((n) => n.target.join(" ")).join(", ")}`;
      return [
        ...res.violations.map((x) => `${x.id} (${x.impact}): ${nodes(x)}`),
        ...res.incomplete.filter((x) => x.id === "aria-prohibited-attr").map((x) => `${x.id} (needs review): ${nodes(x)}`),
      ];
    });
    check(found.length === 0, `${what}: no accessibility violations${found.length ? ` (${found.join("; ").slice(0, 500)})` : ""}`);
    const unnamed = await page.evaluate(() => [...document.querySelectorAll("main table")]
      .filter((t) => t.getClientRects().length && !t.closest("[aria-hidden=true]"))
      .filter((t) => !(t.caption?.textContent?.trim() || t.getAttribute("aria-label")?.trim()
        || (t.getAttribute("aria-labelledby") ?? "").split(/\s+/).some((id) => id && document.getElementById(id)?.textContent?.trim())))
      .map((t) => t.className || "table"));
    check(unnamed.length === 0, `${what}: every table has a name${unnamed.length ? ` (${unnamed.length} without, e.g. ${unnamed.slice(0, 3).join(", ")})` : ""}`);
  };
  // In forced colours (Windows high contrast) a bar, meter or key drawn only with a
  // background colour turns into the page's own colour and disappears: each must keep a
  // colour of its own or a border.
  const forcedColours = async (what) => {
    await page.evaluate(() => {
      const clear = (c) => c === "rgba(0, 0, 0, 0)" || c === "transparent";
      const under = (el) => { for (let e = el.parentElement; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor; if (!clear(c)) return c; } return "rgb(255, 255, 255)"; };
      document.querySelectorAll("[data-smoke-mark]").forEach((e) => e.removeAttribute("data-smoke-mark"));
      for (const el of document.querySelectorAll("main *")) {
        if (el.closest("svg, input, select, textarea, button") || el.children.length || el.textContent.trim()) continue;
        const box = el.getBoundingClientRect();
        if (box.width < 2 || box.height < 2) continue;
        const cs = getComputedStyle(el);
        if (clear(cs.backgroundColor) || cs.backgroundImage !== "none" || cs.backgroundColor === under(el)) continue;
        el.setAttribute("data-smoke-mark", "");
      }
    });
    await page.emulateMedia({ forcedColors: "active" });
    const lost = await page.evaluate(() => {
      const canvas = getComputedStyle(document.body).backgroundColor;
      return [...document.querySelectorAll("[data-smoke-mark]")].filter((el) => {
        const cs = getComputedStyle(el);
        const border = ["Top", "Right", "Bottom", "Left"].some((s) => parseFloat(cs[`border${s}Width`]) > 0 && cs[`border${s}Style`] !== "none" && cs[`border${s}Color`] !== canvas);
        return cs.backgroundColor === canvas && !border && !(parseFloat(cs.outlineWidth) > 0 && cs.outlineStyle !== "none");
      }).map((el) => `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`);
    });
    await page.emulateMedia({ forcedColors: "none" });
    check(lost.length === 0, `${what}: bars, meters and keys stay visible in forced colours${lost.length ? ` (${lost.length} lost, e.g. ${[...new Set(lost)].slice(0, 4).join(", ")})` : ""}`);
  };

  // 1. Every route of the app (scripts/routes.cjs, checked against App.tsx by a unit test),
  // in light and in dark: no error, and accessible.
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const [route, address] of Object.entries(ROUTES)) {
      await go(address);
      const what = `page ${route} (${scheme})`;
      clean(what);
      if (route === "/checks") check(/#\/test-library/.test(page.url()), `${what}: the old address opens the Test library`);
      if (route === "*") check(/not found|no page/i.test(await page.locator("main h1").innerText()), `${what}: an unknown address says so`);
      await accessible(what);
      if (scheme === "light") await forcedColours(what);
    }
  }
  await page.emulateMedia({ colorScheme: "light" });

  // 2. Object graph: expand, fold, filter (in the address, through reload and back), path.
  await go("/graph?start=" + encodeURIComponent("acme:host:web01"));
  await page.waitForSelector(".bloom-node");
  const count = () => page.locator(".bloom-node").count();
  const before = await count();
  await page.locator('.bloom-node[aria-label^="Index: web"]').first().focus();
  await page.keyboard.press("+");
  await until((n) => document.querySelectorAll(".bloom-node").length > n, before);
  const expanded = await count();
  check(expanded > before, `graph: expanding adds objects (${before} -> ${expanded})`);
  await page.keyboard.press("-");
  check(await until((n) => document.querySelectorAll(".bloom-node").length < n, expanded), "graph: folding takes them away");
  const folded = await count();
  await page.keyboard.press("+");
  await until((n) => document.querySelectorAll(".bloom-node").length > n, folded);
  // The object graph keeps its filters in a drawer, closed until asked.
  await page.locator('.bloom-more > summary').click();
  await page.locator('summary:has-text("Types")').click();
  await page.locator('.bloom-types-list label:has-text("Index") input').first().uncheck();
  await page.locator('summary:has-text("Types")').click();
  check(await poll(async () => /gtypes=index/.test(page.url())), "graph: a filter is kept in the address");
  await until(() => document.querySelectorAll(".bloom-node.context").length === 1);
  check((await page.locator(".bloom-node.context").count()) === 1, "graph: the hidden index stays greyed, keeping its links");
  await page.reload();
  await page.waitForSelector(".bloom-node");
  check(await until(() => /1 hidden/.test(document.querySelector(".bloom-types > summary")?.textContent ?? "")), "graph: the filter survives a reload");
  await page.locator(".bloom-node.selected").focus();
  await page.keyboard.press("Enter");
  await page.getByPlaceholder("How is it connected to…").fill("web_errors");
  await page.locator(".bloom-path .bloom-matches button").first().click();
  check(await until(() => /Path \(\d+ links?\)/.test(document.querySelector(".bloom-path")?.innerText ?? ""), null, 20000), "graph: a path is found and listed");
  clean("object graph");
  await go("/");
  await page.goBack();
  await page.waitForSelector(".bloom-node");
  check(/gtypes=index/.test(page.url()), "graph: back returns to the filtered view");
  clean("back to the graph");

  // 2b. What a copied link keeps, and the controls around the graph.
  await page.reload();
  await page.waitForSelector(".bloom-node");
  check(await until(() => document.querySelectorAll(".bloom-node.on-path").length > 1), "graph: a link with a path draws and marks the path again");
  const drawnBefore = await steady(count);
  await page.locator('button[aria-label="Clear the path"]').click();
  check(await poll(async () => /false\]|"cleared":true\}\]/.test(decodeURIComponent(page.url()))), "graph: clearing the path is kept in the address");
  await page.reload();
  await page.waitForSelector(".bloom-node");
  await until((n) => document.querySelectorAll(".bloom-node").length === n, drawnBefore);
  check((await page.locator(".bloom-node.on-path").count()) === 0 && (await count()) === drawnBefore, "graph: a cleared path stays cleared (its objects kept)");
  // Read once the layout has stopped moving.
  const spread = await steady(() => page.evaluate(() => {
    const xy = [...document.querySelectorAll(".bloom-svg g.bloom-node")].map((g) => (/translate\(([^,]+),([^)]+)\)/.exec(g.getAttribute("transform")) || []).slice(1).map(Number));
    const span = (i) => Math.max(...xy.map((p) => p[i])) - Math.min(...xy.map((p) => p[i]));
    return [span(0), span(1)].map(Math.round);
  }));
  check(spread[0] > 200 && spread[1] > 200, `graph: objects are laid out, not piled up (${spread.map(Math.round).join("×")})`);
  if (!(await page.evaluate(() => document.querySelector(".bloom-more")?.open))) await page.locator(".bloom-more > summary").click();
  await page.locator('summary:has-text("Links")').click();
  await page.locator("main h1").click();
  check((await page.locator("details.bloom-types[open]").count()) === 0, "graph: a tap outside closes the Links menu");
  const other = page.locator(".bloom-node:not(.selected):not(.context)").first();
  await other.focus();
  await page.keyboard.press("Enter");
  await page.locator('.bloom-panel button:has-text("Start here")').click();
  const startOf = () => new URLSearchParams(page.url().split("?")[1]).get("start") ?? "";
  await poll(async () => !!startOf() && startOf() !== "acme:host:web01");
  const startNow = startOf();
  check(!!startNow && startNow !== "acme:host:web01", `graph: Start here puts the new start in the address (${startNow})`);
  await page.locator(".bloom-node:not(.selected)").first().focus();
  await page.keyboard.press("Delete");
  check(await until(() => !!document.activeElement?.closest(".bloom-svg, .bloom-panel"), null, 3000), "graph: after hiding an object the focus stays in the graph");
  clean("graph links and controls");

  // 2c. Fitting, and addresses this catalog cannot follow.
  const cutOff = () => page.evaluate(() => {
    const v = document.querySelector(".bloom-svg").getBoundingClientRect();
    return [...document.querySelectorAll(".bloom-svg text.bloom-label:not(.bloom-label-off)")].map((t) => t.getBoundingClientRect())
      .filter((r) => r.width && (r.left < v.left - 1 || r.right > v.right + 1 || r.top < v.top - 1 || r.bottom > v.bottom + 1)).length;
  });
  await go("/graph?start=" + encodeURIComponent("acme:index:web"));
  await page.waitForSelector(".bloom-node");
  check(await poll(async () => (await cutOff()) === 0, 10000), "graph: no object name is cut off at the edge once fitted");
  await page.setViewportSize({ width: 700, height: 900 });
  check(await poll(async () => (await cutOff()) === 0, 10000), "graph: fitted again when the window narrows");
  await page.setViewportSize({ width: 1280, height: 900 });
  await go("/graph?start=" + encodeURIComponent("acme:index:no_such_index"));
  await page.waitForSelector(".bloom-node");
  check(await until(() => /has no object “acme:index:no_such_index”/.test(document.querySelector(".bloom-note")?.innerText ?? "")), "graph: a start the catalog lacks is named, and another start used");
  await go("/graph?start=" + encodeURIComponent("acme:index:web") + "&gstack=" + encodeURIComponent("no-such-stack"));
  await page.waitForSelector(".bloom-node");
  await poll(async () => !page.url().includes("gstack") && (await count()) > 1);
  check(!page.url().includes("gstack") && (await count()) > 1, `graph: a stack the catalog lacks is dropped rather than hiding everything (${await count()} drawn)`);
  clean("graph fitting and stale addresses");
  check((await page.locator('.bloom-svg [tabindex="0"]').count()) === 1, "graph: one Tab stop in the graph (arrow keys move within it)");
  {
    const find = page.locator('input[aria-label="Find an object to start from"]:visible');
    await find.fill("acme_w");
    await find.press("ArrowDown");
    check((await page.evaluate(() => document.activeElement?.getAttribute("role"))) === "option", "graph: Down moves from the search box into its matches");
    await page.keyboard.press("Escape");
    check((await page.locator('ul[aria-label="Objects to start from"]').count()) === 0, "graph: Escape closes the matches");
    await find.fill("zzzz-none");
    // The search runs a moment after typing: wait for its answer rather than read it at once.
    const said = await page.locator(".bloom-find", { hasText: "No object matches" }).first().waitFor({ timeout: 3000 }).then(() => true, () => false);
    check(said, "graph: a search with no match says so");
    await find.fill("");
    const dl = page.locator("details.bloom-download:visible").first();
    await dl.locator("summary").click();
    await page.keyboard.press("Escape");
    check((await dl.getAttribute("open")) === null, "graph: Escape closes the Download menu");
    // Hide an object from its panel; Show hidden brings it back.
    const before = await page.locator("g.bloom-node").count();
    await page.locator("g.bloom-node").nth(1).locator(".bloom-shape").first().click({ force: true });
    await page.locator('.bloom-panel button:has-text("Hide")').first().click();
    const shown = page.locator('button:has-text("Show hidden")').first();
    await until((n) => document.querySelectorAll("g.bloom-node").length === n - 1, before, 5000);
    check((await page.locator("g.bloom-node").count()) === before - 1 && (await shown.count()) === 1, "graph: Hide removes the object and offers Show hidden");
    await shown.click();
    check(await until((n) => document.querySelectorAll("g.bloom-node").length === n, before, 5000), "graph: Show hidden brings it back");
  }
  {
    // A phone: two fingers zoom the graph.
    const phone = await browser.newContext({ ...devices["iPhone 13"] });
    const pp = await phone.newPage();
    await pp.goto(`${BASE}/#/graph?start=${encodeURIComponent("acme:index:web")}`);
    await pp.waitForSelector(".bloom-node", { timeout: 60000 });
    await pp.locator(".bloom-svg").scrollIntoViewIfNeeded();
    const bx = await pp.locator(".bloom-svg").boundingBox();
    const cx = bx.x + bx.width / 2, cy = bx.y + bx.height / 2;
    const scale = () => pp.evaluate(() => Number(/scale\(([^)]+)\)/.exec(document.querySelector(".bloom-svg > g[transform]").getAttribute("transform"))[1]));
    const cdp = await phone.newCDPSession(pp);
    const at = (d) => [{ x: cx - d, y: cy, id: 1 }, { x: cx + d, y: cy, id: 2 }];
    // The zoom the graph was fitted at, once fitting has finished.
    const k0 = await steady(scale);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: at(20) });
    for (let d = 30; d <= 80; d += 10) await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: at(d) });
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    check(await until((k) => Number(/scale\(([^)]+)\)/.exec(document.querySelector(".bloom-svg > g[transform]").getAttribute("transform"))[1]) > k * 2, k0, 3000, pp), "graph: on a phone, pinching zooms in");
    // The Download menu opens on the screen, not off its left edge.
    await pp.locator("details.bloom-more > summary").tap();
    await pp.locator("details.bloom-download:visible > summary").tap();
    await pp.locator(".bloom-download-menu").waitFor({ state: "visible" });
    // The menu is moved onto the screen once it has opened.
    const vw0 = pp.viewportSize().width;
    await poll(async () => { const b = await pp.locator(".bloom-download-menu").boundingBox(); return b && b.x >= 0 && b.x + b.width <= vw0 + 1; }, 3000);
    const mb = await pp.locator(".bloom-download-menu").boundingBox();
    const vw = pp.viewportSize().width;
    check(mb && mb.x >= 0 && mb.x + mb.width <= vw + 1, `graph: on a phone, the Download menu is on the screen (${mb && Math.round(mb.x)}+${mb && Math.round(mb.width)} of ${vw})`);
    // Role × index: a tap on a cell says it in words (no hover on a phone).
    await pp.locator('[role=tab]:has-text("Role")').tap();
    const cell = pp.locator("td.access-cell.access-direct, td.access-cell.access-inherited").first();
    await cell.tap();
    check((await pp.locator(".access-said-line").textContent()).trim() === (await cell.getAttribute("aria-label")), "matrix: tapping a cell says what it means");
    await phone.close();
  }

  // 3. Cypher drawn in the graph; the other graphs.
  await go("/graph?q=" + encodeURIComponent("MATCH (r:role)-[:grantsAccess]->(i:index) RETURN r, i LIMIT 5"));
  // Docked over the graph: objects found are drawn at once; the Table tab lists the rows.
  await page.waitForSelector(".cypher-tabs", { timeout: 30000 });
  check(await until(() => document.querySelectorAll(".bloom-node").length > 1), "cypher: results are drawn in the graph");
  await page.locator('.cypher-tabs button:has-text("Table")').click();
  check((await page.locator(".cypher-results tbody tr").count()) > 0, "cypher: the Table tab lists the rows");
  clean("cypher");
  for (const r of ["/dataflow?view=graph", "/deployment?view=graph"]) {
    await go(r);
    await page.waitForSelector(".bloom-node", { timeout: 30000 });
    clean(`graph ${r}`);
  }

  // 3b. Back undoes a tab change on a page (R-38); a link to another site's catalog is ignored (R-19).
  await go("/deployment");
  await page.locator('[role="tab"]:has-text("Server classes")').click();
  check(await poll(async () => /view=/.test(page.url())), "history: a tab change is in the address");
  await page.goBack();
  await poll(async () => /#\/deployment$/.test(page.url()));
  check(/#\/deployment$/.test(page.url()) && (await page.locator("main h1").count()) === 1, "history: back undoes the tab change and stays on the page");
  clean("history");
  await page.goto(`${BASE}/?bundle=${encodeURIComponent("https://evil.example/catalog.json")}#/`);
  await page.waitForSelector("main h1", { timeout: 60000 });
  check(/was ignored/.test(await page.locator("main").innerText()), "bundle: another site's catalog is refused, with a notice");
  errors = [];

  // 3c. Tiles and the filter bar (R-41, R-43): a tile filters, a chip removes it, back restores it.
  await go("/findings");
  const tiles = page.locator(".tiles .stat-action");
  check((await tiles.count()) >= 2 && (await page.locator(".tiles .static").count()) >= 1, "tiles: ones that lead somewhere are marked, plain figures are not");
  await page.locator('.tiles button:has-text("warning")').first().click();
  await poll(async () => /status=warning/.test(page.url()));
  await until(() => [...document.querySelectorAll(".fb-chip")].some((c) => /Status/.test(c.textContent ?? "")), null, 5000);
  check(/status=warning/.test(page.url()) && (await page.locator('.fb-chip:has-text("Status")').count()) === 1, "filter bar: a tile's filter shows as a chip");
  await page.locator('.filter-bar label:has-text("Object type") select').selectOption({ index: 1 });
  await until(() => document.querySelectorAll(".fb-chip").length === 2);
  check((await page.locator(".fb-chip").count()) === 2 && /of \d+ findings/.test(await page.locator(".fb-count").innerText()), "filter bar: each filter is a chip, with how many are shown");
  await page.locator('.fb-chip:has-text("Status") button').click();
  await poll(async () => !/status=/.test(page.url()));
  await until(() => document.querySelectorAll(".fb-chip").length === 1, null, 5000);
  check(!/status=/.test(page.url()) && (await page.locator(".fb-chip").count()) === 1, "filter bar: removing a chip removes its filter");
  await page.goBack();
  check(await poll(async () => /status=warning/.test(page.url())), "filter bar: back brings the removed filter back");
  const contains = page.locator(".filter-bar input[type=search]");
  await contains.pressSequentially("tok", { delay: 20 });
  // The filter follows a pause after typing.
  await poll(async () => /q=tok/.test(page.url()), 5000);
  await until(() => [...document.querySelectorAll(".fb-chip")].some((c) => /Contains/.test(c.textContent ?? "")), null, 5000);
  check(/q=tok/.test(page.url()) && (await page.locator('.fb-chip:has-text("Contains")').count()) === 1, "filter bar: what is typed filters after a pause, every letter kept");
  await page.locator(".fb-clear").click();
  await until(() => document.querySelectorAll(".fb-chip").length === 0);
  check((await page.locator(".fb-chip").count()) === 0 && (await contains.inputValue()) === "", "filter bar: Clear all clears every filter, the search box too");
  clean("tiles and filter bar");

  // 3d. Accessibility: every table named; diagrams one Tab stop, named by what they show;
  // bars, meters and keys still drawn in forced colours (Windows high contrast).
  for (const r of Object.values(require("./routes.cjs").ROUTES)) {
    await go(r);
    const unnamed = await page.evaluate(() => [...document.querySelectorAll("main table")].filter((t) => {
      const by = t.getAttribute("aria-labelledby");
      return !t.querySelector(":scope > caption")?.textContent?.trim() && !t.getAttribute("aria-label") && !(by && document.getElementById(by.split(" ")[0])?.textContent?.trim());
    }).map((t) => t.querySelector("th")?.textContent?.trim() ?? "?"));
    check(unnamed.length === 0, `a11y ${r}: every table has a name${unnamed.length ? ` (unnamed: ${unnamed.join(", ")})` : ""}`);
  }
  await go("/dataflow");
  const boxes = page.locator(".dataflow-pipeline .topo-diagram-node");
  if (await boxes.count()) {
    check((await page.locator('.dataflow-pipeline .topo-diagram-node[tabindex="0"]').count()) === 1, "a11y: the data flow diagram is one Tab stop");
    const first = boxes.first();
    check(/\d/.test((await first.getAttribute("aria-label")) ?? ""), `a11y: a data flow box is named with its counts (${await first.getAttribute("aria-label")})`);
    await page.locator('.dataflow-pipeline .topo-diagram-node[tabindex="0"]').focus();
    const before = await page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
    await page.keyboard.press("ArrowDown");
    const after = await page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
    check(!!after && after !== before, "a11y: an arrow key moves to the next data flow box");
  }
  await page.emulateMedia({ forcedColors: "active" });
  for (const [r, sel] of [["/insights", ".rank-bar"], ["/datasize", ".size-bar-fill, .size-key, .size-swatch"], ["/servers", ".server-meter-fill, .version-fill"], ["/compare", "span.seg, .cmp-key"]]) {
    await go(r);
    const lost = await page.evaluate((sel) => {
      const canvas = getComputedStyle(document.body).backgroundColor;
      const els = [...document.querySelectorAll(sel)].filter((e) => e.getBoundingClientRect().width > 0);
      return { n: els.length, lost: els.filter((e) => { const cs = getComputedStyle(e); return cs.backgroundColor === canvas && parseFloat(cs.borderTopWidth) === 0; }).length };
    }, sel);
    check(lost.lost === 0, `a11y forced colours ${r}: ${lost.n} bars and keys still drawn (${lost.lost} lost)`);
  }
  await page.emulateMedia({ forcedColors: "none" });
  clean("accessibility");

  // 4. SQL console.
  await go("/sql?q=" + encodeURIComponent("SELECT type, count(*) AS n FROM entities GROUP BY type ORDER BY n DESC"));
  await page.waitForFunction(() => /\d+ rows?/.test(document.querySelector("main")?.innerText ?? ""), null, { timeout: 60000 });
  clean("sql");

  // 5. A hostile catalog.
  const file = path.join(DIST, "smoke-hostile.json");
  fs.writeFileSync(file, JSON.stringify(hostileCatalog()));
  const evil = "smoke-hostile.json";
  for (const r of ["/", "/search?q=script", "/entity/" + encodeURIComponent("evil:index:<script>alert(1)</script>"), "/entity/" + encodeURIComponent("evil:savedSearch:app/noname"),
    "/entity/" + encodeURIComponent("evil:role:admin"), "/graph?start=" + encodeURIComponent("evil:role:admin"), "/governance", "/insights"]) {
    await go(r, evil);
    const boundary = await page.locator("text=could not show this page").count();
    check(boundary === 0, `hostile catalog ${r}: renders`);
    errors = errors.filter((e) => !/could not show this page/.test(e) || boundary);
    clean(`hostile catalog ${r}`);
  }
  await go("/entity/" + encodeURIComponent("evil:index:<script>alert(1)</script>"), evil);
  const hrefs = await page.locator("main a[href]").evaluateAll((as) => as.map((a) => a.getAttribute("href")));
  check(!hrefs.some((h) => /^(javascript|data):/i.test(h)), "hostile catalog: no javascript: or data: link is clickable");
  check(hrefs.includes("https://example.com"), "hostile catalog: the https link stays");
  check(dialogs === 0, "hostile catalog: no script ran (no dialog)");
  check(await page.evaluate(() => !({}).polluted), "hostile catalog: no prototype pollution");
  fs.unlinkSync(file);

  await browser.close();
  console.log(failures.length ? `\n${failures.length} failed:\n- ${failures.join("\n- ")}` : "\nAll passed.");
  process.exit(failures.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
