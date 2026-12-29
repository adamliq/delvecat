// Stress the object graph: expand objects and open bundles until it stops growing, and record
// for each step what is drawn and held, settle time, the longest frame and the heap.
// usage: node scripts/graph-stress.cjs <app url> <served catalog path or ""> <start id> <label> <hub|bundle|breadth> <steps>
// e.g.   node scripts/graph-stress.cjs http://localhost:4173 large/catalog.json big:index:idx_0525 large bundle 60
// Writes <label>.json and <label>-final.png in the current directory.
const { chromium } = require("playwright");
const [BASE, BUNDLE, START, LABEL, STRATEGY = "breadth", MAX = "60"] = process.argv.slice(2);
const MAXSTEPS = Number(MAX);

(async () => {
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1440, height: 1000 } });
  const p = await ctx.newPage();
  await p.addInitScript(() => {
    window.__lt = [];
    new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__lt.push([e.startTime, e.duration]); }).observe({ type: "longtask", buffered: true });
  });
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  const cdp = await ctx.newCDPSession(p);
  await cdp.send("Performance.enable");
  const heap = async () => Math.round((await cdp.send("Performance.getMetrics")).metrics.find((x) => x.name === "JSHeapUsedSize").value / 1e6);
  const q = BUNDLE ? `?bundle=${BUNDLE}` : "";
  const t0 = Date.now();
  await p.goto(`${BASE}/${q}#/graph?start=${encodeURIComponent(START)}`);
  await p.waitForSelector(".bloom-node", { timeout: 300000 });
  const loadMs = Date.now() - t0;

  // Wait until no node moves for 300 ms; returns ms taken.
  const settle = async () => {
    const s = Date.now(); let last = "", same = 0;
    while (Date.now() - s < 20000) {
      const sig = await p.evaluate(() => [...document.querySelectorAll(".bloom-node")].map((g) => g.getAttribute("transform")).join("|"));
      if (sig === last) { if (++same >= 3) break; } else same = 0;
      last = sig; await p.waitForTimeout(100);
    }
    return Date.now() - s - 300;
  };
  const state = () => p.evaluate(() => {
    const gs = [...document.querySelectorAll(".bloom-node")];
    const pos = gs.map((g) => { const m = /translate\(([-\d.e]+),([-\d.e]+)\)/.exec(g.getAttribute("transform") || ""); return m ? [+m[1], +m[2]] : [0, 0]; });
    let stacked = 0; // nodes whose centre is within 3 units of another's: one hides the other
    for (let i = 0; i < pos.length; i++) for (let j = i + 1; j < pos.length; j++) if (Math.abs(pos[i][0] - pos[j][0]) < 3 && Math.abs(pos[i][1] - pos[j][1]) < 3) stacked++;
    const status = document.querySelector(".bloom-filters [role=status]")?.textContent?.trim() ?? "";
    const labels = gs.map((g) => g.getAttribute("aria-label") || "");
    return {
      drawn: gs.length,
      bundles: labels.filter((l) => /^\+\d|bundle|group/i.test(l)).length,
      links: document.querySelectorAll(".bloom-link").length,
      linkLabels: document.querySelectorAll(".bloom-link-label").length,
      stacked, status,
      note: document.querySelector(".bloom .notice")?.textContent?.trim() ?? "",
    };
  });

  const rows = [];
  let s0 = await settle();
  rows.push({ step: 0, action: "start", settleMs: s0, ...(await state()), heapMB: await heap() });
  const tried = new Set();
  for (let step = 1; step <= MAXSTEPS; step++) {
    // Pick the next node: not expanded yet and not tried. hub: highest-degree first (largest r);
    // breadth: in drawing order (oldest first). Bundles count as nodes to open.
    const pick = await p.evaluate(({ tried, strategy }) => {
      const gs = [...document.querySelectorAll(".bloom-node")];
      // A bundle or group is described by the "Press plus to open" hint (aria-describedby).
      const c = gs.map((g, i) => ({ i, label: g.getAttribute("aria-label") || "", opens: /-open$/.test(g.getAttribute("aria-describedby") || ""), r: +(g.querySelector("circle,rect,path,polygon")?.getBoundingClientRect().width || 0) }))
        .filter((x) => !/expanded/.test(x.label) && !tried.includes(x.label));
      if (strategy === "hub") c.sort((a, b) => b.r - a.r);
      // bundle: open bundles and groups first (to push to the cap), else hub order.
      if (strategy === "bundle") c.sort((a, b) => (Number(b.opens) - Number(a.opens)) || b.r - a.r);
      return c[0] ?? null;
    }, { tried: [...tried], strategy: STRATEGY });
    if (!pick) { rows.push({ step, action: "nothing left to expand" }); break; }
    tried.add(pick.label);
    const before = await state();
    const lt0 = await p.evaluate(() => performance.now());
    const tStart = Date.now();
    await p.locator(".bloom-node").nth(pick.i).focus();
    await p.keyboard.press("+");
    const settleMs = await settle();
    const longest = await p.evaluate((s) => Math.round(Math.max(0, ...window.__lt.filter(([t]) => t >= s).map(([, d]) => d))), lt0);
    const st = await state();
    rows.push({ step, action: pick.label.slice(0, 60), added: st.drawn - before.drawn, totalMs: Date.now() - tStart, settleMs, longestTaskMs: longest, ...st, heapMB: await heap() });
    if (st.note && /at most/.test(st.note) && st.drawn === before.drawn) { rows.push({ step, action: "cap reached: " + st.note.slice(0, 90) }); }
  }
  // Interaction cost at the end: hover redraw and a Fit.
  const h0 = Date.now();
  await p.locator(".bloom-node").nth(1).locator("circle, path, rect, polygon").first().hover({ force: true });
  await p.waitForTimeout(50);
  const hoverMs = Date.now() - h0 - 50;
  const f0 = Date.now();
  await p.locator("button", { hasText: /^Fit$/ }).first().click();
  const fitSettle = await settle();
  const fin = await state();
  await p.screenshot({ path: `${process.cwd()}/${LABEL}-final.png` });
  const summary = { label: LABEL, start: START, strategy: STRATEGY, loadMs, steps: rows.length - 1, final: fin, hoverMs, fitMs: Date.now() - f0, fitSettle, heapMB: await heap(), errors: errors.slice(0, 5) };
  require("fs").writeFileSync(`${process.cwd()}/${LABEL}.json`, JSON.stringify({ summary, rows }, null, 1));
  console.log(JSON.stringify(summary));
  await b.close();
})().catch((e) => { console.error("FAILED", e.message); process.exit(1); });
