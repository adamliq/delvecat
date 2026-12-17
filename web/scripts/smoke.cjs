#!/usr/bin/env node
/**
 * Browser smoke and interaction tests of the web app on the demo catalog, in headless
 * Chromium: every page renders with no error (no error boundary, no uncaught exception, no
 * console error); the graphs expand, fold, filter (with the view kept in the address,
 * through reload and back), find paths and draw a Cypher query; the SQL console runs a
 * query; and a hostile catalog (markup in names, data: and javascript: links, objects off
 * the schema) renders as text without breaking any page.
 *
 *   node scripts/smoke.cjs <app url> <dist dir the app is served from>
 *
 * e.g. node scripts/smoke.cjs http://localhost:4173 dist (the demo catalog in dist/catalog).
 * Exits 1 on any failure, listing them. Needs Playwright (require('playwright')).
 */
const fs = require("node:fs");
const path = require("node:path");
const { chromium, devices } = require("playwright");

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
  const go = async (hash, bundle) => {
    await page.goto(`${BASE}/${bundle ? `?bundle=${encodeURIComponent(bundle)}` : ""}#${hash}`);
    await page.waitForSelector("main h1", { timeout: 60000 });
    await page.waitForTimeout(600);
  };

  // 1. Every page.
  const routes = ["/", "/search?q=web", "/entity/" + encodeURIComponent("acme:index:web"), "/glossary", "/domains", "/properties", "/insights", "/compare",
    "/stacks", "/deployment", "/dataflow", "/datasize", "/graph", "/schemas", "/coverage", "/health", "/findings", "/help", "/governance", "/changes", "/sql"];
  for (const r of routes) { await go(r); clean(`page ${r}`); }

  // 2. Object graph: expand, fold, filter (in the address, through reload and back), path.
  await go("/graph?start=" + encodeURIComponent("acme:host:web01"));
  await page.waitForSelector(".bloom-node");
  const count = () => page.locator(".bloom-node").count();
  const before = await count();
  await page.locator('.bloom-node[aria-label^="Index: web"]').first().focus();
  await page.keyboard.press("+");
  await page.waitForTimeout(1500);
  const expanded = await count();
  check(expanded > before, `graph: expanding adds objects (${before} -> ${expanded})`);
  await page.keyboard.press("-");
  await page.waitForTimeout(1500);
  check((await count()) < expanded, "graph: folding takes them away");
  await page.keyboard.press("+");
  await page.waitForTimeout(1500);
  // The object graph keeps its filters in a drawer, closed until asked.
  await page.locator('.bloom-more > summary').click();
  await page.locator('summary:has-text("Types")').click();
  await page.locator('.bloom-types-list label:has-text("Index") input').first().uncheck();
  await page.locator('summary:has-text("Types")').click();
  await page.waitForTimeout(800);
  check(/gtypes=index/.test(page.url()), "graph: a filter is kept in the address");
  check((await page.locator(".bloom-node.context").count()) === 1, "graph: the hidden index stays greyed, keeping its links");
  await page.reload();
  await page.waitForSelector(".bloom-node");
  await page.waitForTimeout(1000);
  check(/1 hidden/.test(await page.locator(".bloom-types > summary").first().textContent()), "graph: the filter survives a reload");
  await page.locator(".bloom-node.selected").focus();
  await page.keyboard.press("Enter");
  await page.getByPlaceholder("How is it connected to…").fill("web_errors");
  await page.waitForTimeout(400);
  await page.locator(".bloom-path .bloom-matches button").first().click();
  await page.waitForTimeout(2500);
  check(/Path \(\d+ links?\)/.test(await page.locator(".bloom-path").innerText()), "graph: a path is found and listed");
  clean("object graph");
  await go("/");
  await page.goBack();
  await page.waitForSelector(".bloom-node");
  check(/gtypes=index/.test(page.url()), "graph: back returns to the filtered view");
  clean("back to the graph");

  // 2b. What a copied link keeps, and the controls around the graph.
  await page.reload();
  await page.waitForSelector(".bloom-node");
  await page.waitForTimeout(1500);
  const drawnBefore = await count();
  check((await page.locator(".bloom-node.on-path").count()) > 1, "graph: a link with a path draws and marks the path again");
  await page.locator('button[aria-label="Clear the path"]').click();
  await page.waitForTimeout(500);
  check(/false\]|"cleared":true\}\]/.test(decodeURIComponent(page.url())), "graph: clearing the path is kept in the address");
  await page.reload();
  await page.waitForSelector(".bloom-node");
  await page.waitForTimeout(1500);
  check((await page.locator(".bloom-node.on-path").count()) === 0 && (await count()) === drawnBefore, "graph: a cleared path stays cleared (its objects kept)");
  const spread = await page.evaluate(() => {
    const xy = [...document.querySelectorAll(".bloom-svg g.bloom-node")].map((g) => (/translate\(([^,]+),([^)]+)\)/.exec(g.getAttribute("transform")) || []).slice(1).map(Number));
    const span = (i) => Math.max(...xy.map((p) => p[i])) - Math.min(...xy.map((p) => p[i]));
    return [span(0), span(1)];
  });
  check(spread[0] > 200 && spread[1] > 200, `graph: objects are laid out, not piled up (${spread.map(Math.round).join("×")})`);
  if (!(await page.evaluate(() => document.querySelector(".bloom-more")?.open))) await page.locator(".bloom-more > summary").click();
  await page.locator('summary:has-text("Links")').click();
  await page.locator("main h1").click();
  check((await page.locator("details.bloom-types[open]").count()) === 0, "graph: a tap outside closes the Links menu");
  const other = page.locator(".bloom-node:not(.selected):not(.context)").first();
  await other.focus();
  await page.keyboard.press("Enter");
  await page.locator('.bloom-panel button:has-text("Start here")').click();
  await page.waitForTimeout(1500);
  const startNow = new URLSearchParams(page.url().split("?")[1]).get("start") ?? "";
  check(!!startNow && startNow !== "acme:host:web01", `graph: Start here puts the new start in the address (${startNow})`);
  await page.locator(".bloom-node:not(.selected)").first().focus();
  await page.keyboard.press("Delete");
  await page.waitForTimeout(400);
  check(await page.evaluate(() => !!document.activeElement?.closest(".bloom-svg, .bloom-panel")), "graph: after hiding an object the focus stays in the graph");
  clean("graph links and controls");

  // 2c. Fitting, and addresses this catalog cannot follow.
  const cutOff = () => page.evaluate(() => {
    const v = document.querySelector(".bloom-svg").getBoundingClientRect();
    return [...document.querySelectorAll(".bloom-svg text.bloom-label:not(.bloom-label-off)")].map((t) => t.getBoundingClientRect())
      .filter((r) => r.width && (r.left < v.left - 1 || r.right > v.right + 1 || r.top < v.top - 1 || r.bottom > v.bottom + 1)).length;
  });
  await go("/graph?start=" + encodeURIComponent("acme:index:web"));
  await page.waitForTimeout(2000);
  check((await cutOff()) === 0, "graph: no object name is cut off at the edge once fitted");
  await page.setViewportSize({ width: 700, height: 900 });
  await page.waitForTimeout(1500);
  check((await cutOff()) === 0, "graph: fitted again when the window narrows");
  await page.setViewportSize({ width: 1280, height: 900 });
  await go("/graph?start=" + encodeURIComponent("acme:index:no_such_index"));
  await page.waitForSelector(".bloom-node");
  await page.waitForTimeout(1000);
  check(/has no object “acme:index:no_such_index”/.test(await page.locator(".bloom-note").innerText().catch(() => "")), "graph: a start the catalog lacks is named, and another start used");
  await go("/graph?start=" + encodeURIComponent("acme:index:web") + "&gstack=" + encodeURIComponent("no-such-stack"));
  await page.waitForSelector(".bloom-node");
  await page.waitForTimeout(1000);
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
    await page.waitForTimeout(600);
    const shown = page.locator('button:has-text("Show hidden")').first();
    check((await page.locator("g.bloom-node").count()) === before - 1 && (await shown.count()) === 1, "graph: Hide removes the object and offers Show hidden");
    await shown.click();
    await page.waitForTimeout(1200);
    check((await page.locator("g.bloom-node").count()) === before, "graph: Show hidden brings it back");
  }
  {
    // A phone: two fingers zoom the graph.
    const phone = await browser.newContext({ ...devices["iPhone 13"] });
    const pp = await phone.newPage();
    await pp.goto(`${BASE}/#/graph?start=${encodeURIComponent("acme:index:web")}`);
    await pp.waitForSelector(".bloom-node", { timeout: 60000 });
    await pp.waitForTimeout(2000);
    await pp.locator(".bloom-svg").scrollIntoViewIfNeeded();
    const bx = await pp.locator(".bloom-svg").boundingBox();
    const cx = bx.x + bx.width / 2, cy = bx.y + bx.height / 2;
    const scale = () => pp.evaluate(() => Number(/scale\(([^)]+)\)/.exec(document.querySelector(".bloom-svg > g[transform]").getAttribute("transform"))[1]));
    const cdp = await phone.newCDPSession(pp);
    const at = (d) => [{ x: cx - d, y: cy, id: 1 }, { x: cx + d, y: cy, id: 2 }];
    const k0 = await scale();
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: at(20) });
    for (let d = 30; d <= 80; d += 10) await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: at(d) });
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await pp.waitForTimeout(400);
    check((await scale()) > k0 * 2, "graph: on a phone, pinching zooms in");
    // The Download menu opens on the screen, not off its left edge.
    await pp.locator("details.bloom-more > summary").tap();
    await pp.locator("details.bloom-download:visible > summary").tap();
    await pp.waitForTimeout(300);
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
  await page.waitForTimeout(1500);
  check((await count()) > 1, "cypher: results are drawn in the graph");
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
  await page.waitForTimeout(400);
  check(/view=/.test(page.url()), "history: a tab change is in the address");
  await page.goBack();
  await page.waitForTimeout(600);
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
  await page.waitForTimeout(500);
  check(/status=warning/.test(page.url()) && (await page.locator('.fb-chip:has-text("Status")').count()) === 1, "filter bar: a tile's filter shows as a chip");
  await page.locator('.filter-bar label:has-text("Object type") select').selectOption({ index: 1 });
  await page.waitForTimeout(400);
  check((await page.locator(".fb-chip").count()) === 2 && /of \d+ findings/.test(await page.locator(".fb-count").innerText()), "filter bar: each filter is a chip, with how many are shown");
  await page.locator('.fb-chip:has-text("Status") button').click();
  await page.waitForTimeout(400);
  check(!/status=/.test(page.url()) && (await page.locator(".fb-chip").count()) === 1, "filter bar: removing a chip removes its filter");
  await page.goBack();
  await page.waitForTimeout(600);
  check(/status=warning/.test(page.url()), "filter bar: back brings the removed filter back");
  const contains = page.locator(".filter-bar input[type=search]");
  await contains.pressSequentially("tok", { delay: 20 });
  await page.waitForTimeout(500);
  check(/q=tok/.test(page.url()) && (await page.locator('.fb-chip:has-text("Contains")').count()) === 1, "filter bar: what is typed filters after a pause, every letter kept");
  await page.locator(".fb-clear").click();
  await page.waitForTimeout(400);
  check((await page.locator(".fb-chip").count()) === 0 && (await contains.inputValue()) === "", "filter bar: Clear all clears every filter, the search box too");
  clean("tiles and filter bar");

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
