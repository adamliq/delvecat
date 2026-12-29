// End-to-end test of the Licoryx Delvecat Splunk app against a disposable test Splunk.
//
// It builds, cancels and replaces the app's catalog, so never point it at a Splunk
// that matters. Setup (see splunk-app/README.md, "Testing"): the app installed, the
// roles delvecat_user and delvecat_publisher, and the users admin, viewer
// (user + delvecat_user), publisher (user + delvecat_publisher) and plain (user),
// with the passwords below. Run from web/ (for Playwright):
//   NODE_TLS_REJECT_UNAUTHORIZED=0 node ../splunk-app/test/e2e.cjs \
//     http://localhost:8000 https://localhost:8089 [section,...]   (e.g. csp)
// The TLS override is for the test Splunk's self-signed certificate only.
const { chromium } = require('playwright');
const WEB = process.argv[2] || 'http://localhost:8000';
const MGMT = process.argv[3] || 'https://localhost:8089';
const ONLY = process.argv[4] ? new Set(process.argv[4].split(',')) : null;
const USERS = {
  admin: 'DevPass-1234!', viewer: 'Viewer-1234!', publisher: 'Publish-1234!', plain: 'Plain-1234!',
};
const KV = '/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog';
const results = [];
const skipped = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rest(method, path, user = 'admin', form) {
  const headers = { Authorization: 'Basic ' + Buffer.from(`${user}:${USERS[user]}`).toString('base64') };
  let body;
  if (form) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = new URLSearchParams({ ...form, output_mode: 'json' }).toString();
  }
  const sep = path.includes('?') ? '&' : '?';
  const r = await fetch(`${MGMT}${path}${method === 'GET' ? sep + 'output_mode=json' : ''}`, { method, headers, body });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
const buildDoc = async () => (await rest('GET', `${KV}/build`)).json;
const pointer = async () => (await rest('GET', `${KV}/current`)).json;

/** Wait until the build document belongs to a new search and is no longer running. */
async function waitBuild(prevSid, timeoutMs = 240000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const d = await buildDoc();
    if (d && d.sid !== prevSid && d.state !== 'running') return d;
    await sleep(1500);
  }
  return null;
}

async function oneshot(search, user = 'admin') {
  const r = await rest('POST', `/servicesNS/${user}/delvecat/search/jobs`, user, { search, exec_mode: 'oneshot' });
  return r.json || { text: r.text };
}

let browser;
async function session(user) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(`${WEB}/en-US/account/login`);
  await page.fill('input[name=username]', user);
  await page.fill('input[name=password]', USERS[user]);
  await page.click('input[type=submit]');
  await page.waitForURL(/app\/launcher/, { timeout: 90000 });
  return { page, errors, close: () => ctx.close() };
}
const app = (hash = '') => `${WEB}/en-US/app/delvecat/catalog${hash}`;
const mainText = async (page) => (await page.locator('main').innerText().catch(() => '')).replace(/\s+/g, ' ');

async function uiBuild(page, { setup, replaceAnyway } = {}) {
  const prev = (await buildDoc())?.sid;
  await page.goto(app('#/build'));
  await page.waitForSelector('fieldset.parts', { state: 'attached', timeout: 30000 });
  await sleep(1500);
  // The parts list is folded away until someone opens it.
  await page.evaluate(() => document.querySelectorAll('details.parts-details').forEach((d) => { d.open = true; }));
  if (setup) await setup(page);
  // Replacing with a smaller catalog asks first.
  const accept = (d) => void d.accept();
  page.once('dialog', accept);
  await page.click(replaceAnyway ? 'button:has-text("Build and replace anyway")' : 'button:has-text("Build now")');
  page.off('dialog', accept);
  const doc = await waitBuild(prev);
  await sleep(2500); // the page polls every 2 s
  return doc;
}

const sections = {
  async access() {
    const plain = await session('plain');
    await plain.page.goto(app());
    await sleep(3000);
    check('user without delvecat_user does not get the app', /not available|App not found/i.test(await plain.page.locator('body').innerText()));
    await plain.close();
    const r = await oneshot('| delvecatbuild dryrun=true', 'viewer');
    const msg = JSON.stringify(r.messages || r);
    check('viewer cannot run | delvecatbuild', /Unknown search command|not found|permission/i.test(msg), msg.slice(0, 120));
    const w = await rest('POST', `${KV}/batch_save`, 'viewer');
    check('viewer cannot write the catalog collection', w.status >= 400, `HTTP ${w.status}`);
  },

  async empty() {
    // These checks need a Splunk with no catalog published (a fresh install). Elsewhere they
    // are skipped, not failed: removing a catalog to test this would be a write.
    if ((await pointer())?.generation) {
      console.log('SKIP  empty: a catalog is published here; these checks run on a fresh install');
      skipped.push('empty');
      return;
    }
    const v = await session('viewer');
    await v.page.goto(app());
    await v.page.waitForSelector('h1');
    await sleep(2000);
    const vt = await mainText(v.page);
    check('viewer, no catalog: "No catalog loaded" shown', vt.includes('No catalog loaded'));
    check('viewer has no Build button', (await v.page.locator('.open-buttons a:has-text("Build")').count()) === 0);
    check('viewer, no catalog: not offered Build the catalog, told who can build', (await v.page.locator('.welcome-actions a').count()) === 0 && vt.includes('Ask a Splunk admin to build the catalog'));
    await v.page.goto(app('#/build'));
    await sleep(2500);
    check('viewer on the Build page is told the role it needs', (await mainText(v.page)).includes('Building needs the delvecat_publisher role'));
    check('viewer pages without script errors', v.errors.length === 0, v.errors.join('; '));
    await v.close();
    const a = await session('admin');
    await a.page.goto(app());
    await a.page.waitForSelector('h1');
    await sleep(2000);
    check('admin, no catalog: Build button in the header', (await a.page.locator('.open-buttons a:has-text("Build")').count()) === 1);
    await a.page.click('.welcome-actions a:has-text("Build the catalog")');
    await a.page.waitForSelector('.parts-details summary', { timeout: 20000 });
    const all = await a.page.locator('.parts-details summary').innerText();
    const [, on, of] = /(\d+) of (\d+)/.exec(all) || [];
    check('Build page opens from the empty state, every part but field discovery', !!on && +on === +of - 1, all.trim());
    await a.close();
  },

  async build() {
    const a = await session('admin');
    // The page starts from the previous build's parts plus any added since (by design); with
    // none, the default. Read what it starts with from the page itself.
    await a.page.goto(app('#/build'));
    await a.page.waitForSelector('.build-form', { timeout: 60000 });
    const startText = await a.page.locator('.build-form-foot').innerText();
    const m = /(\d+) of \d+ parts/.exec(startText) || /All (\d+) parts/.exec(startText);
    const expected = m ? Number(m[1]) : 69;
    const prevParts = (await buildDoc())?.options?.parts;
    const t0 = Date.now();
    const doc = await uiBuild(a.page);
    check('default build from the page finishes and publishes', doc?.state === 'done' && !doc.dryRun,
      `${doc?.entities} objects, ${doc?.edges} relationships in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
    check(`build ran the page's starting selection (${expected} parts)`,
      doc?.options?.parts?.length === expected && (!!prevParts || !doc.options.parts.includes('fields')));
    // An inventory that reached its limit says so ("partial", only the N with the most events
    // were kept): expected on a test Splunk with many sources, and not a failure.
    const problems = (doc?.problems || []).filter((p) => p.status !== 'skipped' && !(p.status === 'partial' && /only the [\d,]+ .* were kept/.test(p.message || '')));
    check('no part failed', problems.length === 0, problems.map((p) => p.connector + ': ' + p.message).join('; '));
    const text = await mainText(a.page);
    check('page shows the result and reloads the catalog', text.includes('Last build') && text.includes(`${doc?.entities?.toLocaleString('en-US')} objects`));
    const p = await pointer();
    check('pointer names admin as publisher', p?.publishedBy === 'admin', p?.generation);
    check('page errors', a.errors.length === 0, a.errors.join('; '));
    await a.close();
  },

  async browse() {
    const v = await session('viewer');
    const visit = async (hash, wait, name, test) => {
      await v.page.goto(app(hash));
      try { await v.page.waitForSelector(wait, { timeout: 30000 }); } catch {}
      await sleep(1500);
      const t = await mainText(v.page);
      check(`viewer: ${name}`, test(t), t.slice(0, 90));
    };
    await visit('', 'h1', 'home shows the catalog', (t) => /Catalog overview/.test(t) && /objects/.test(t));
    await visit('#/search?q=_internal', 'main', 'search finds _internal', (t) => /_internal/.test(t));
    await visit('#/search?type=savedSearch', 'main', 'browse saved searches', (t) => /saved search/i.test(t));
    // open an index's page
    await v.page.goto(app('#/search?q=_internal&type=index'));
    await sleep(2000);
    const link = v.page.locator('main a[href*="entity/"]').first();
    if (await link.count()) {
      await link.click();
      await sleep(2000);
      const t = await mainText(v.page);
      check('viewer: object page opens (index _internal)', /_internal/.test(t) && /(Lineage|Relationships|Overview)/i.test(t), t.slice(0, 80));
    } else check('viewer: object page opens (index _internal)', false, 'no link');
    await visit('#/schemas', 'h1', 'Schemas page', (t) => /Schema/i.test(t));
    await visit('#/coverage', 'h1', 'Coverage page', (t) => /coverage/i.test(t));
    await visit('#/health', 'h1', 'Health page', (t) => /health/i.test(t));
    await visit('#/findings', 'h1', 'Findings page', (t) => /Findings/.test(t) && /critical/.test(t));
    await visit('', 'h1', 'home says what the catalog covers', (t) => /What this catalog covers/.test(t) && /\d+ read/.test(t));
    await visit('#/governance', 'h1', 'Governance page', (t) => /Governance/i.test(t));
    await visit('#/insights', 'h1', 'Insights page', (t) => /Insights/i.test(t));
    await visit('#/deployment', 'h1', 'Deployment page', (t) => /Deployment topology/.test(t));
    await visit('#/dataflow', 'h1', 'Data flow page', (t) => /Data flow/.test(t));
    await visit('#/datasize', 'h1', 'Data size page', (t) => /Data size/.test(t) && /On disk/.test(t));
    await visit('#/graph', '.bloom-node', 'Object graph page', (t) => /Object graph/.test(t) && /shown/.test(t));
    await visit('#/graph?q=' + encodeURIComponent('MATCH (r:role)-[:grantsAccess]->(c:capability) RETURN r.name AS role, count(c) AS capabilities ORDER BY capabilities DESC'), '.cypher-results tbody tr', 'Object graph: a Cypher query from a link', (t) => /\d+ rows? in \d+ ms/.test(t) && /admin/.test(t));
    await visit('#/changes?from=3', 'h1', 'Changes between builds', (t) => /Changes/.test(t) && (/over \d+ builds/.test(t) || /between the build of/.test(t) || /first build/.test(t)));
    await v.page.goto(app('#/sql'));
    await v.page.waitForSelector('button:has-text("Run")', { timeout: 30000 });
    await sleep(2000);
    await v.page.locator('textarea').fill("SELECT type, count(*) AS n FROM entities GROUP BY type ORDER BY n DESC");
    await v.page.click('button:has-text("Run")');
    try { await v.page.waitForSelector('main table tbody tr', { timeout: 20000 }); } catch {}
    const rows = await v.page.locator('main table tbody tr').count();
    check('viewer: SQL console runs a query', rows > 3, `${rows} rows`);
    const chartBtn = v.page.locator('.sql-results-bar button:has-text("Chart")');
    if (await chartBtn.count()) await chartBtn.click();
    check('viewer: SQL result drawn as a chart', (await v.page.locator('.sql-chart svg .chart-bar').count()) > 3);
    await v.page.locator('textarea').fill('SELECT lastused FROM entities');
    await v.page.click('button:has-text("Run")');
    await sleep(500);
    const err = await v.page.locator('.sql-error').innerText().catch(() => '');
    check('viewer: SQL error suggests a close column', /Did you mean last_used/.test(err.replace(/\s+/g, ' ')), err.slice(0, 80));
    // The console cannot change its data, even with a pragma; Stop ends a runaway query;
    // the tables are kept in the browser and reopened on the next visit.
    const sqlError = async (sql) => {
      const prev = await v.page.locator('.sql-error').innerText().catch(() => '');
      await v.page.locator('textarea').fill(sql);
      await v.page.click('button:has-text("Run")');
      // a new message (the previous query's error may still be shown)
      try { await v.page.waitForFunction((p) => { const t = document.querySelector('.sql-error')?.textContent; return t && t !== p; }, prev, { timeout: 20000 }); } catch {}
      return (await v.page.locator('.sql-error').innerText().catch(() => '')).replace(/\s+/g, ' ');
    };
    const sqlValue = async (alias, sql) => {
      await v.page.locator('textarea').fill(sql);
      await v.page.click('button:has-text("Run")');
      await v.page.waitForFunction((a) => [...document.querySelectorAll('.sql-main th')].some((th) => th.textContent.trim().startsWith(a)), alias, { timeout: 30000 });
      return v.page.locator('.sql-main table tbody tr').first().innerText();
    };
    const before = await sqlValue('n_before', 'SELECT count(*) AS n_before FROM entities');
    const del = await sqlError('DELETE FROM entities');
    check('viewer: SQL console refuses writes', /readonly/.test(del), del.slice(0, 80));
    const prag = await sqlError('PRAGMA query_only = 0; DELETE FROM entities');
    check('viewer: SQL console refuses switching writes on', /not authorized/.test(prag), prag.slice(0, 80));
    await v.page.locator('textarea').fill('WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) AS forever FROM n');
    await v.page.click('button:has-text("Run")');
    let stopped = '';
    try {
      await v.page.waitForSelector('button:has-text("Stop")', { timeout: 10000 });
      await sleep(1000);
      await v.page.click('button:has-text("Stop")');
      await v.page.waitForFunction(() => /Stopped/.test(document.querySelector('.sql-error')?.textContent || ''), null, { timeout: 15000 });
      stopped = 'Stopped';
    } catch (e) { stopped = String(e.message).slice(0, 80); }
    check('viewer: Stop ends a runaway SQL query', stopped === 'Stopped', stopped);
    const after = await sqlValue('n_after', 'SELECT count(*) AS n_after FROM entities');
    check('viewer: SQL data unchanged after refused writes and Stop', after === before && Number(before.replace(/\D/g, '')) > 0, `${before} / ${after}`);
    await v.page.reload();
    await v.page.waitForSelector('button.btn-primary:has-text("Run"):not([disabled])', { timeout: 30000 });
    const kept = await v.page.locator('.sql-main p.muted.small').first().innerText().catch(() => '');
    check('viewer: SQL tables kept in the browser for the next visit', /kept in this browser from your last visit/.test(kept), kept.slice(0, 90));
    check('viewer has no Build button with a catalog either', (await v.page.locator('.open-buttons a:has-text("Build")').count()) === 0);
    check('viewer pages without script errors', v.errors.length === 0, v.errors.join('; '));
    await v.close();
  },

  async fields() {
    const a = await session('admin');
    const doc = await uiBuild(a.page, {
      setup: async (p) => {
        if (!(await p.isChecked('label.parts-item:has-text("Discover fields") input'))) {
          await p.check('label.parts-item:has-text("Discover fields") input');
        }
        await p.locator('input[list="delvecat-index-names"]').fill('_internal');
        await p.fill('input.input-seconds', '120');
      },
    });
    check('build with field discovery in _internal finishes', doc?.state === 'done',
      `${doc?.entities} objects; options ${JSON.stringify({ fieldIndexes: doc?.options?.fieldIndexes, t: doc?.options?.searchTimeout, n: doc?.options?.parts?.length })}`);
    const jobs = (await rest('GET', '/services/search/jobs?count=300')).json?.entry || [];
    const searches = jobs.map((e) => ({ spl: e.content.search || '', app: e.acl?.app }));
    const samples = searches.map((j) => j.spl).filter((s) => s.includes('fieldsummary') && !s.includes('inputlookup'));
    check('every field sample searched only _internal', samples.length > 0 && samples.every((s) => s.includes('(index="_internal")') && !s.includes('index=*')), `${samples.length} sample searches`);
    // Lookup files no definition describes: their header is read in the file's own app.
    const headers = searches.filter((j) => /^\| inputlookup "[^"]+" max=20 \| fieldsummary \| fields field/.test(j.spl));
    check('lookup headers read in each file\'s app, field names only', headers.length > 0 && headers.some((j) => j.app && j.app !== 'search'),
      headers.map((j) => `${j.app}: ${j.spl.slice(15, 45)}`).slice(0, 3).join('; '));
    await a.page.goto(app('#/schemas'));
    await sleep(3000);
    check('Schemas page lists sourcetypes with discovered fields', /splunkd/.test(await mainText(a.page)));
    await a.close();
  },

  async partial() {
    const a = await session('admin');
    const before = (await pointer())?.entities;
    let doc = await uiBuild(a.page, {
      setup: async (p) => {
        if (!(await p.isChecked('input[aria-label="Select all parts"]'))) await p.click('input[aria-label="Select all parts"]');
        await p.click('input[aria-label="Select all parts"]'); // none
        await p.click('input[aria-label="Select all of Platform"]');
        const n = await p.locator('.parts-all').innerText();
        check('picker: Select all clears, a group selects its 8 parts', /\b8 of \d+/.test(n), n.trim());
        check('picker warns about a partial catalog', (await mainText(p)).includes('Only the selected parts are read'));
      },
    });
    check('partial build is not published over a bigger catalog', doc?.state === 'failed' && doc.reason === 'smaller' && doc.partial === true,
      `${doc?.entities} vs ${doc?.previousEntities}`);
    check('current catalog unchanged', (await pointer())?.entities === before);
    const t = await mainText(a.page);
    check('page explains it was a partial selection', t.includes('Only some parts were selected'));
    doc = await uiBuild(a.page, { replaceAnyway: true });
    check('"Build and replace anyway" publishes the partial catalog', doc?.state === 'done' && (await pointer())?.entities === doc.entities, `${doc?.entities} objects`);
    // restore a complete catalog
    let allParts = 0;
    doc = await uiBuild(a.page, {
      setup: async (p) => {
        await p.click('input[aria-label="Select all parts"]'); // some -> all
        if (!(await p.isChecked('input[aria-label="Select all parts"]'))) await p.click('input[aria-label="Select all parts"]');
        allParts = +(/ of (\d+)/.exec(await p.locator(".parts-all").innerText()) || [])[1];
      },
    });
    check('Select all builds the complete catalog again', doc?.state === 'done' && doc.options.parts.length === allParts, `${doc?.entities} objects, ${doc?.options?.parts?.length} of ${allParts} parts`);
    await a.close();
  },

  async health() {
    const ACKS = '/servicesNS/nobody/delvecat/storage/collections/data/delvecat_acks';
    await rest('DELETE', ACKS); // start clean
    const p = await pointer();
    const pub = await session('publisher');
    await pub.page.goto(app('#/health'));
    await pub.page.waitForSelector('.tile-btn', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    const trend = await pub.page.locator('.health-trend svg').count();
    check('Health page draws the trend over builds', trend === 1, `catalog ${p?.generation}`);
    // The thresholds are folded under "Thresholds".
    await pub.page.click('details.health-thresholds > summary').catch(() => {});
    const t = await mainText(pub.page);
    check('Health page lists every area with findings and the thresholds used', /Thresholds stale after/.test(t) && /Findings by check/.test(t), t.slice(0, 120));
    await pub.page.locator('.remedy summary').first().click(); // its contents are built when opened
    await sleep(300);
    const link = await pub.page.locator('.remedy a:has-text("Open in Splunk search")').first().getAttribute('href').catch(() => null);
    check('How to fix links to a Splunk search', !!link && /\/app\/search\/search\?q=/.test(link), link || 'no link');
    const before = await pub.page.locator('.finding').count();
    // The controls are folded under "Acknowledge" on each finding.
    await pub.page.locator('.ack-compact summary').first().click();
    await pub.page.locator('.ack-form button:has-text("Add note")').first().click();
    await pub.page.locator('.ack-form input[aria-label=Note]').first().fill('e2e: known');
    await pub.page.locator('.ack-form button:has-text("Accept finding")').first().click();
    await sleep(1500);
    const stored = (await rest('GET', ACKS)).json || [];
    check('publisher accepts a finding: saved in the app\'s KV collection', stored.length === 1 && stored[0].by === 'publisher' && stored[0].note === 'e2e: known',
      JSON.stringify(stored[0] || {}).slice(0, 120));
    // Each area shows a page of findings that refills from the next, so count the tile.
    const ackTile = await pub.page.locator('.tile-btn:has-text("acknowledged") .tile-num').innerText().catch(() => '');
    // It stays in view, saying so with an Undo, until the filters change.
    check('accepted finding is counted and shown as accepted', ackTile.trim() === '1' && (await pub.page.locator('.finding').count()) <= before
      && (await pub.page.locator('.ack-state button:has-text("Undo")').count()) >= 1, `acknowledged tile: ${ackTile}`);
    check('publisher pages without script errors', pub.errors.length === 0, pub.errors.join('; '));
    await pub.close();

    const v = await session('viewer');
    await v.page.goto(app('#/health'));
    await v.page.waitForSelector('.tile-btn', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    await v.page.click('label:has-text("Show acknowledged") input'); await sleep(500);
    await sleep(500);
    const vt = await mainText(v.page);
    check('viewer sees who accepted it', /Accepted by publisher: e2e: known/.test(vt));
    check('viewer cannot acknowledge (no form)', (await v.page.locator('.ack-form').count()) === 0);
    const viaRest = await fetch(`${MGMT}${ACKS}/batch_save?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`viewer:${USERS.viewer}`).toString('base64'), 'Content-Type': 'application/json' },
      body: JSON.stringify([{ _key: 'ack-x', entity: 'x', check: 'y', state: 'accepted', status: 'warning', at: 'now' }]),
    });
    check('viewer cannot write acknowledgements through REST', viaRest.status >= 400, `HTTP ${viaRest.status}`);
    check('viewer pages without script errors', v.errors.length === 0, v.errors.join('; '));
    await v.close();

    const pub2 = await session('publisher');
    await pub2.page.goto(app('#/health'));
    await pub2.page.waitForSelector('.tile-btn', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    await pub2.page.click('label:has-text("Show acknowledged") input'); await sleep(500);
    await pub2.page.locator('.ack-state button:has-text("Undo")').first().click();
    await sleep(1500);
    check('publisher undoes it: removed from the collection', ((await rest('GET', ACKS)).json || []).length === 0);
    await pub2.close();
  },

  async findings() {
    // Acknowledge from a row of Findings (0.48): saved for the team in the app's own
    // collection; viewers see who decided, but cannot.
    const ACKS = '/servicesNS/nobody/delvecat/storage/collections/data/delvecat_acks';
    await rest('DELETE', ACKS);
    const pub = await session('publisher');
    await pub.page.goto(app('#/findings'));
    await pub.page.waitForSelector('.tiles', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    if (!(await pub.page.locator('.ack-compact').count())) {
      skipped.push('findings: nothing to acknowledge');
      await pub.close();
      return;
    }
    await pub.page.locator('.ack-compact summary').first().click();
    await pub.page.locator('.ack-compact button:has-text("Snooze 7 days")').first().click();
    await sleep(1500);
    const stored = (await rest('GET', ACKS)).json || [];
    check('Findings: publisher snoozes a finding from its row (app KV collection)',
      stored.length === 1 && stored[0].state === 'snoozed' && stored[0].by === 'publisher' && !!stored[0].until,
      JSON.stringify(stored[0] || {}).slice(0, 120));
    const tile = (await pub.page.locator('.tile:has-text("acknowledged")').innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    check('Findings: the snoozed finding is counted and hidden', /^1 acknowledged\s*hidden/.test(tile), tile);
    check('Findings page without script errors (publisher)', pub.errors.length === 0, pub.errors.join('; '));
    await pub.close();
    const v = await session('viewer');
    await v.page.goto(app('#/findings'));
    await v.page.waitForSelector('.tiles', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    check('Findings: a viewer has no Acknowledge controls', (await v.page.locator('.ack-compact, .ack-form').count()) === 0);
    await v.close();
    await rest('DELETE', ACKS);
  },

  async pages() {
    const v = await session('viewer');
    const go = async (hash, wait) => {
      await v.page.goto(app(hash));
      try { await v.page.waitForSelector(wait, { timeout: 30000 }); } catch {}
      await sleep(1200);
    };
    await go('', '.glance');
    check('home: at-a-glance tiles and types grouped by area', (await v.page.locator('.glance .tile').count()) >= 3 && (await v.page.locator('.type-group h3').count()) >= 3);
    await go('#/search?q=_internal&view=table', 'table');
    check('search: table view', (await v.page.locator('main table tbody tr').count()) > 0);
    await go('#/search?q=_internal', '.entity-row');
    check('search: matched words highlighted', (await v.page.locator('.entity-row mark').count()) > 0);
    await v.page.goto(app('#/search?q=_internal&type=index'));
    await sleep(2000);
    const idx = v.page.locator('main a[href*="entity/"]').first();
    if (await idx.count()) { await idx.click(); await sleep(2000); }
    check('object page: "On this page" menu', (await v.page.locator('.section-nav button').count()) >= 4);
    await go('#/search?type=savedSearch&q=index', '.entity-row');
    const ss = v.page.locator('main a[href*="savedSearch"]').first();
    if (await ss.count()) { await ss.click(); await sleep(2000); }
    check('object page: SPL highlighted with linked objects', (await v.page.locator('pre.spl .spl-command, pre.spl .spl-field').count()) > 0,
      `${await v.page.locator('pre.spl a.spl-link').count()} links`);
    await go('#/coverage', 'h1');
    const cov = await mainText(v.page);
    check('coverage: summary by tactic or no detections', /Summary by tactic|no detections/.test(cov) || (await v.page.locator('main table').count()) > 0);
    await go('#/insights?target=described', '.worklist');
    check('insights: a target opens its worklist', (await v.page.locator('.worklist').count()) === 1);
    await go('#/compare?mode=many', 'h1');
    check('compare: several schemas mode', /Several, or against a data model/.test(await mainText(v.page)));
    await go('#/glossary?unused=1', 'h1');
    const noTerms = /No glossary terms/.test(await mainText(v.page));
    check('glossary: filters kept in the URL', noTerms || await v.page.isChecked('label:has-text("Only unused terms") input').catch(() => false), noTerms ? 'no terms in this catalog' : '');
    await go('#/search?q=_internal', '.entity-row');
    await v.page.locator('.entity-row a.entity-name').first().click();
    await sleep(1500);
    check('object opened from a search has Back to results and copy buttons', (await v.page.locator('.back-link a').count()) === 1 && (await v.page.locator('.object-actions [aria-label="Copy"] button').count()) === 2);
    await go('', '.recent-list');
    check('Home lists recently viewed objects', (await v.page.locator('.recent-list li').count()) >= 1);
    await v.page.selectOption('select[aria-label=Theme]', 'dark');
    await sleep(300);
    check('theme can be chosen', (await v.page.evaluate(() => document.documentElement.dataset.theme)) === 'dark');
    await v.page.selectOption('select[aria-label=Theme]', 'auto');
    await go('#/help', '.help-section');
    await v.page.fill('input[aria-label="Search help"]', 'snooze');
    await sleep(300);
    check('help: page with searchable topics', (await v.page.locator('.help-section').count()) >= 10 && (await v.page.locator('.help-section:not([hidden])').count()) < 10);
    await go('#/health?status=warning', '.tile-btn');
    check('health: filters read from the URL', (await v.page.locator('.filter-bar label:has-text("Status") select').inputValue().catch(() => '')) === 'warning');
    check('viewer pages without script errors', v.errors.length === 0, v.errors.join('; '));
    await v.close();
  },

  async testing() {
    // The test Splunk is the only stack here: it tests its own management port.
    // The tokens endpoint refuses output_mode in the body: post it in the URL only.
    const made = await fetch(`${MGMT}/services/authorization/tokens?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`admin:${USERS.admin}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ name: 'publisher', audience: 'delvecat-e2e', expires_on: '+1h' }).toString(),
    });
    const madeJson = await made.json().catch(() => ({}));
    const token = madeJson?.entry?.[0]?.content?.token;
    const tokenId = madeJson?.entry?.[0]?.content?.id;
    check('test token created', !!token, `HTTP ${made.status}`);
    const p = await session('publisher');
    await p.page.goto(app('#/testing'));
    await p.page.waitForSelector('form.testing-form', { timeout: 60000 });
    await sleep(1500);
    const run = async (verify) => {
      await p.page.fill('form.testing-form input[type=text]', 'https://127.0.0.1:8089');
      await p.page.fill('form.testing-form input[type=password]', token || '');
      const box = p.page.locator('label:has-text("Verify the TLS certificate") input');
      if ((await box.isChecked()) !== verify) await box.click();
      await p.page.click('button:has-text("Test connection")');
      await p.page.waitForSelector('section[aria-live] h2', { timeout: 60000 }).catch(() => {});
      await sleep(500);
      return mainText(p.page);
    };
    let t = await run(false);
    check('testing: reaches the stack, token accepted, app and catalog found', /Reachable/.test(t) && /Token accepted\s*✓ OK/.test(t) && /App installed\s*✓ OK/.test(t) && /Catalog published\s*✓ OK/.test(t), t.slice(t.indexOf('127.0.0.1:8089'), t.indexOf('127.0.0.1:8089') + 300));
    check('testing: the token field is cleared after the test', (await p.page.inputValue('form.testing-form input[type=password]')) === '');
    t = await run(true);
    check('testing: an untrusted certificate fails the TLS step with advice', /Not reachable/.test(t) && /not trusted/.test(t));
    check('publisher pages without script errors', p.errors.length === 0, p.errors.join('; '));
    await p.close();
    const v = await session('viewer');
    await v.page.goto(app('#/testing'));
    await v.page.waitForSelector('form.testing-form', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    check('viewer cannot run connection tests', await v.page.isDisabled('button:has-text("Test connection")') && /Only catalog publishers/.test(await mainText(v.page)));
    await v.close();
    const denied = await fetch(`${MGMT}/services/delvecat/connectivity?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`viewer:${USERS.viewer}`).toString('base64'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://127.0.0.1:8089' }),
    });
    check('viewer is refused by the endpoint too', denied.status === 403, `HTTP ${denied.status}`);
    if (tokenId) await rest('DELETE', `/services/authorization/tokens/publisher?id=${encodeURIComponent(tokenId)}`);
  },

  async transfer() {
    // A second "stack": the recorded test fixtures, built as instance es-e2e, imported as a file.
    const fs = require('fs');
    const path = require('path');
    const { execSync } = require('child_process');
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'delvecat-e2e-'));
    const file = path.join(dir, 'es.json');
    execSync(`uv run delvecat-ingest build --fixtures tests/fixtures/splunk-9.4-dev --instance es-e2e --instance-name "ES e2e" --out ${file}`,
      { cwd: path.join(__dirname, '../../ingestion'), stdio: 'ignore' });
    const before = await pointer();
    const p = await session('publisher');
    await p.page.goto(app('#/build'));
    await p.page.waitForSelector('.transfer', { timeout: 60000 });
    await sleep(1500);
    const [download] = await Promise.all([
      p.page.waitForEvent('download', { timeout: 60000 }),
      p.page.click('button:has-text("Download this catalog")'),
    ]);
    const saved = path.join(dir, download.suggestedFilename());
    await download.saveAs(saved);
    const exported = JSON.parse(require('zlib').gunzipSync(fs.readFileSync(saved)).toString());
    check('export downloads the published catalog', exported.entities.length === before.entities && /\.json\.gz$/.test(saved), `${exported.entities.length} objects, ${path.basename(saved)}`);
    await p.page.click('.transfer .seg button:has-text("From a file")');
    await p.page.setInputFiles('.transfer input[type=file]', file);
    await p.page.click('.transfer button:has-text("Import")');
    await p.page.waitForSelector('.transfer [role=status], .transfer [role=alert]', { timeout: 300000 });
    let t = await p.page.locator('.transfer').innerText();
    let ptr = await pointer();
    check('import a file: combined with this stack', /Imported from file/.test(t) && (ptr.instances || []).includes('es-e2e') && (ptr.instances || []).length >= 2, `${ptr.instances}`);
    check('pointer names the importer', ptr.publishedBy === 'publisher' && /^file /.test(ptr.importedFrom || ''));
    // A build keeps the imported instance, replacing only this stack's part.
    const prev = (await buildDoc())?.sid;
    await oneshot('| delvecatbuild searchtimeout=120', 'admin'); // admin, as the other sections: a narrower view is refused as "much smaller"
    const doc = await waitBuild(prev);
    ptr = await pointer();
    const own = doc?.instance;
    check('a build keeps imported instances and replaces only its own part', doc?.state === 'done' && (ptr.instances || []).includes('es-e2e')
      && (ptr.instances || []).every((i) => i === 'es-e2e' || i === own), `${ptr.instances}; kept ${doc?.keptInstances}`);
    await p.page.reload();
    await p.page.waitForSelector('.transfer', { timeout: 60000 });
    await sleep(1500);
    // Directly from a stack, with a token: this test Splunk itself (refused, see below).
    const madeResp = await fetch(`${MGMT}/services/authorization/tokens?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`admin:${USERS.admin}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ name: 'publisher', audience: 'delvecat-e2e', expires_on: '+1h' }).toString(),
    });
    const made = (await madeResp.json().catch(() => ({})))?.entry?.[0]?.content || {};
    await p.page.click('.transfer .seg button:has-text("From another stack")');
    await p.page.fill('.transfer input[type=text]', 'https://127.0.0.1:8089');
    await p.page.fill('.transfer input[type=password]', made.token || '');
    await p.page.click('.transfer label:has-text("Verify the TLS certificate") input');
    await p.page.click('.transfer button:has-text("Import")');
    await sleep(1000);
    await p.page.waitForSelector('.transfer [role=status], .transfer [role=alert]', { timeout: 300000 });
    t = await p.page.locator('.transfer').innerText();
    ptr = await pointer();
    // This test Splunk is the stack itself: an import that would replace this stack's own
    // objects is refused (decision R-02), and the catalog is left as it was.
    check('import from another stack: this stack itself is refused, nothing changed', /would replace this stack's own objects/.test(t) && (ptr.instances || []).includes('es-e2e'), t.slice(-200).replace(/\s+/g, ' '));
    check('publisher pages without script errors', p.errors.length === 0, p.errors.join('; '));
    await p.close();
    // The Build page lists imported stacks; Remove publishes the catalog without one.
    const r = await session('publisher');
    await r.page.goto(app('#/build'));
    await r.page.waitForSelector('.imported-list', { timeout: 60000 }).catch(() => {});
    await sleep(1000);
    const listed = await r.page.locator('.imported-list').innerText().catch(() => '');
    check('Build page lists imported stacks with source and age', /ES e2e/.test(listed) && /from /.test(listed), listed.slice(0, 120));
    await r.page.goto(app('#/health?instance=es-e2e'));
    await r.page.waitForSelector('.tile-btn', { timeout: 60000 }).catch(() => {});
    await sleep(800);
    check('Health filters by stack', (await r.page.locator('.filter-bar label:has-text("Stack") select').inputValue().catch(() => '')) === 'es-e2e');
    // Knowledge objects compared by fingerprint: this Splunk (10.4) and the recorded one (9.4).
    const ownId = ((await pointer()).instances || []).find((i) => i !== 'es-e2e');
    await r.page.goto(app(`#/stacks?a=${encodeURIComponent(ownId)}&b=es-e2e&show=same`));
    await r.page.waitForSelector('.stacks-page .chips', { timeout: 60000 }).catch(() => {});
    await sleep(800);
    const counts = Object.fromEntries((await r.page.locator('.stacks-page .chips button').allInnerTexts())
      .map((t) => [t.replace(/\s*\([\d,]+\)\s*$/, '').trim(), Number((/\(([\d,]+)\)/.exec(t) || [])[1]?.replace(/,/g, '') || 0)]));
    const sameRows = await r.page.locator('.stacks-page .data-table table tbody tr').count().catch(() => 0);
    check('Stacks compares knowledge objects by their settings: some the same, some not, some on one only',
      counts['Same settings'] > 0 && counts['Settings differ'] > 0 && counts['Only on ES e2e'] > 0 && sameRows > 0, JSON.stringify(counts));
    const sameOne = await r.page.locator('.stacks-page .data-table table tbody tr a').first().getAttribute('href').catch(() => null);
    if (sameOne) {
      await r.page.goto(app(sameOne.replace(/^#/, '#')));
      await r.page.waitForSelector('h2:has-text("On other stacks")', { timeout: 30000 }).catch(() => {});
      const there = await r.page.locator('section:has(h2:has-text("On other stacks"))').innerText().catch(() => '');
      check('an object page says how its copy on the other stack compares', /Same settings/.test(there), there.slice(0, 160));
    }
    await r.page.goto(app('#/build'));
    await r.page.waitForSelector('.imported-list', { timeout: 60000 }).catch(() => {});
    await sleep(800);
    r.page.once('dialog', (d) => d.accept());
    await r.page.locator('.imported-list li', { hasText: 'ES e2e' }).locator('button:has-text("Remove")').click();
    await sleep(4000);
    check('Remove takes an imported stack out of the catalog', !((await pointer()).instances || []).includes('es-e2e'));
    check('publisher pages without script errors', r.errors.length === 0, r.errors.join('; '));
    await r.close();
    // Back to this stack only, for the other sections.
    const prev2 = (await buildDoc())?.sid;
    await oneshot('| delvecatbuild keepimported=false replacesmaller=true searchtimeout=120', 'admin');
    await waitBuild(prev2);
    check('keepimported=false builds this stack alone', !((await pointer()).instances || []).includes('es-e2e'));
    if (made.id) await rest('DELETE', `/services/authorization/tokens/publisher?id=${encodeURIComponent(made.id)}`);
    fs.rmSync(dir, { recursive: true, force: true });
  },

  async exchange() {
    // Catalogs through an index: this stack sends (| delvecatexport, | delvecatbuild send=true)
    // with | collect; a second stack is simulated by relaying a catalog imported here under
    // another host name, removing it, and importing it back from the index.
    const IDX = 'delvecat_exchange';
    const made = await rest('POST', '/services/data/indexes', 'admin', { name: IDX });
    check('setup: the exchange index', made.status === 201 || made.status === 409, `HTTP ${made.status}`);
    const collect = async (spl) => ((await oneshot(spl)).results || []);
    const manifests = async (where) => ((await oneshot(`search index=${IDX} delvecat_kind=manifest ${where} | stats count`)).results || [])[0]?.count;
    const arrived = async (gen) => { for (let i = 0; i < 30; i++) { if (await manifests(`delvecat_generation="${gen}"`) === '1') return true; await sleep(2000); } return false; };
    const sentRows = await collect(`| delvecatexport | collect index=${IDX}`);
    const own = sentRows[0] || {};
    check('| delvecatexport | collect sends this stack\'s catalog: a manifest and its parts',
      own.delvecat_kind === 'manifest' && sentRows.length >= 2 && sentRows.slice(1).every((r) => r.delvecat_kind === 'part' && (r.delvecat_data || '').length <= 65536)
      && await arrived(own.delvecat_generation), `${sentRows.length} rows`);
    const built = await collect(`| delvecatbuild replacesmaller=true send=true | collect index=${IDX}`);
    check('| delvecatbuild send=true builds, publishes and sends', built[0]?.delvecat_kind === 'manifest' && await arrived(built[0].delvecat_generation),
      `${built.length} rows`);

    // A second stack: the recorded fixtures as instance idx-e2e, imported here as a file, then
    // sent on as if from host e2e-stack-b, and removed.
    const fs = require('fs');
    const path = require('path');
    const { execSync } = require('child_process');
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'delvecat-e2e-'));
    const file = path.join(dir, 'b.json');
    execSync(`uv run delvecat-ingest build --fixtures tests/fixtures/splunk-9.4-dev --instance idx-e2e --instance-name "Stack B e2e" --out ${file}`,
      { cwd: path.join(__dirname, '../../ingestion'), stdio: 'ignore' });
    const transfer = (body, user = 'publisher') => fetch(`${MGMT}/services/delvecat/transfer?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`${user}:${USERS[user]}`).toString('base64'), 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null) }));
    await transfer({ source: 'file', data: fs.readFileSync(file).toString('base64'), filename: 'b.json', mode: 'combine' });
    const relay = async (host) => (await collect(`| delvecatexport instances="idx-e2e" | collect index=${IDX} host="${host}"`))[0] || {};
    const b1 = await relay('e2e-stack-b');
    check('a stack imported here can be relayed (instances=)', b1.delvecat_kind === 'manifest' && await arrived(b1.delvecat_generation));
    const removed = await transfer({ action: 'remove', instance: 'idx-e2e' });
    check('setup: the second stack is not in this catalog any more', removed.status === 200 && !((await pointer())?.instances || []).includes('idx-e2e'));

    const pub = await session('publisher');
    const lookUp = async () => {
      // Reloaded: builds ran meanwhile (here, by REST), and the states depend on the catalog.
      await pub.page.goto(app('#/build'));
      await pub.page.reload();
      await pub.page.waitForSelector('.transfer', { timeout: 60000 });
      await sleep(1000);
      await pub.page.click('.transfer .seg button:has-text("From an index")');
      await pub.page.click('.transfer button:has-text("Look for catalogs")');
      await pub.page.waitForSelector('.transfer table.offers, .transfer .muted:has-text("No catalog")', { timeout: 60000 }).catch(() => {});
      return pub.page.locator('.transfer table.offers tbody tr');
    };
    const rowText = async (rows) => (await rows.allInnerTexts()).map((t) => t.replace(/\s+/g, ' '));
    let rows = await lookUp();
    let texts = await rowText(rows);
    const bRow = texts.findIndex((t) => t.includes('Stack B e2e') && t.includes('e2e-stack-b'));
    check('From an index lists what stacks sent, with the host and the state', bRow >= 0 && texts[bRow].includes('Not imported yet')
      && texts.some((t) => t.includes('Sent from this stack')), texts.join(' | ').slice(0, 300));
    if (bRow >= 0) {
      await rows.nth(bRow).locator('button:has-text("Import")').click();
      await pub.page.waitForSelector('.transfer [role=status], .transfer [role=alert]', { timeout: 300000 });
    }
    const t = (await pub.page.locator('.transfer').innerText()).replace(/\s+/g, ' ');
    check('import from the index: combined, and the sending host recorded',
      ((await pointer())?.instances || []).includes('idx-e2e') && /from index delvecat_exchange, sent by e2e-stack-b/.test(t), t.slice(0, 200));

    // The same copy sent again from another host: listed as that host's, imported only when named.
    await collect(`search index=${IDX} delvecat_generation="${b1.delvecat_generation}" | collect index=${IDX} host="e2e-echo"`);
    let echoed = null;
    for (let i = 0; i < 30 && !echoed; i++) {
      const list = await transfer({ source: 'index', index: IDX, action: 'list' });
      echoed = (list.json?.offers || []).find((o) => o.host === 'e2e-echo' && o.generation === b1.delvecat_generation && o.importable) || null;
      if (!echoed) await sleep(2000);
    }
    const unnamed = await transfer({ source: 'index', index: IDX, generation: b1.delvecat_generation, mode: 'combine' });
    rows = await lookUp();
    texts = await rowText(rows);
    check('the same copy sent again from another host is listed apart, and importing it means naming the host',
      !!echoed && unnamed.status === 400 && /several hosts/.test(unnamed.json?.error || '')
      && texts.some((r) => r.includes('e2e-echo') && r.includes('sent again by another host') && r.includes('came from e2e-stack-b')),
      `${unnamed.status} ${JSON.stringify(unnamed.json).slice(0, 120)} | ${texts.join(' | ').slice(0, 300)}`);

    // A newer copy from the same host is taken by a build with importindex; one from another host is not.
    const b2 = await relay('e2e-stack-b');
    await arrived(b2.delvecat_generation);
    let doc = ((await oneshot(`| delvecatbuild replacesmaller=true importindex=${IDX}`)).results || [])[0];
    rows = await lookUp();
    texts = await rowText(rows);
    check('a build with importindex takes the newer copy from the same host',
      doc?.status === 'done' && texts.some((t) => t.includes('e2e-stack-b') && t.includes('Imported (this copy)')), texts.join(' | ').slice(0, 300));
    const rogue = await relay('e2e-intruder');
    await arrived(rogue.delvecat_generation);
    await oneshot(`| delvecatbuild replacesmaller=true importindex=${IDX}`);
    const problems = (await buildDoc())?.problems || [];
    check('a newer copy from another host is not taken, and the build says so',
      problems.some((p) => p.connector === 'exchange.refresh' && /e2e-intruder/.test(p.message)), JSON.stringify(problems).slice(0, 200));
    rows = await lookUp();
    texts = await rowText(rows);
    check('...while a person still sees both, and can choose', texts.some((t) => t.includes('e2e-intruder') && t.includes('Newer than the copy imported') && t.includes('came from e2e-stack-b'))
      && texts.some((t) => t.includes('e2e-stack-b') && t.includes('Imported (this copy)'))
      && texts.some((t) => t.includes('e2e-echo') && t.includes('Older than the copy imported')), texts.join(' | ').slice(0, 400));
    // Between builds: | delvecatimport takes a newer copy from the same host, then finds nothing new.
    const b3 = await relay('e2e-stack-b');
    await arrived(b3.delvecat_generation);
    const before = (await pointer())?.generation;
    const took = ((await oneshot(`| delvecatimport index=${IDX}`)).results || [])[0] || {};
    const after = (await pointer())?.generation;
    const again = ((await oneshot(`| delvecatimport index=${IDX}`)).results || [])[0] || {};
    check('| delvecatimport imports a newer copy without a build, then publishes nothing when nothing is new',
      took.status === 'imported' && took.refreshed === '1' && after !== before && again.status === 'nothing' && (await pointer())?.generation === after,
      `${JSON.stringify(took).slice(0, 160)} | ${JSON.stringify(again).slice(0, 120)}`);
    const viewer = await transfer({ source: 'index', index: IDX, action: 'list' }, 'viewer');
    check('only publishers and admins can list or import', viewer.status === 403, `HTTP ${viewer.status}`);
    check('exchange pages without script errors', pub.errors.length === 0, pub.errors.join('; '));
    await pub.close();
    await transfer({ action: 'remove', instance: 'idx-e2e' });
    await rest('DELETE', `/services/data/indexes/${IDX}`);
  },

  async timelimit() {
    const a = await session('admin');
    const doc = await uiBuild(a.page, {
      setup: async (p) => {
        if (!(await p.isChecked('input[aria-label="Select all parts"]'))) await p.click('input[aria-label="Select all parts"]');
        if (!(await p.isChecked('input[aria-label="Select all parts"]'))) await p.click('input[aria-label="Select all parts"]');
        await p.locator('input[list="delvecat-index-names"]').fill('');
        await p.fill('input.input-seconds', '1');
      },
    });
    const timed = (doc?.problems || []).filter((p) => /time limit/.test(p.message));
    check('build with a 1-second search limit still finishes', doc?.state === 'done' || doc?.reason === 'smaller', `${doc?.state} ${doc?.reason || ''}`);
    console.log(`      parts that hit the 1 s limit: ${timed.map((p) => p.connector).join(', ') || 'none'}`);
    const shown = await mainText(a.page);
    if (timed.length) check('timed-out parts are listed on the page', shown.includes('time limit'));
    await a.close();
  },

  async cancel() {
    const a = await session('admin');
    await a.page.goto(app('#/build'));
    await a.page.waitForSelector('fieldset.parts', { state: 'attached' });
    await sleep(1500);
    await a.page.fill('input.input-seconds', '300');
    await a.page.click('button:has-text("Build now")');
    await a.page.waitForSelector('button:has-text("Cancel")', { timeout: 20000 });
    await sleep(1500);
    await a.page.click('button:has-text("Cancel")');
    try { await a.page.waitForSelector(':is(h2, h3):has-text("Last build failed")', { timeout: 30000 }); } catch {}
    check('Cancel stops a running build', (await mainText(a.page)).includes('ended before it finished'));
    const prev = (await buildDoc())?.sid;
    await a.page.click('button:has-text("Build now")');
    const doc = await waitBuild(prev);
    await sleep(2500);
    check('a new build right after a cancel finishes', doc?.state === 'done' && (await mainText(a.page)).includes('Last build'), `${doc?.entities} objects`);
    await a.close();
  },

  async concurrency() {
    const prev = (await buildDoc())?.sid;
    const first = rest('POST', '/servicesNS/admin/delvecat/search/jobs', 'admin', { search: '| delvecatbuild', exec_mode: 'oneshot' });
    await sleep(2500);
    const second = await oneshot('| delvecatbuild');
    const msg = JSON.stringify(second.messages || second).slice(0, 200);
    check('a second build is refused while one runs', /still running/.test(msg), msg);
    await first;
    const doc = await waitBuild(prev);
    check('the first build still finishes', doc?.state === 'done');
  },

  async publisher() {
    const p = await session('publisher');
    await p.page.goto(app());
    await p.page.waitForSelector('h1');
    await sleep(2000);
    check('publisher sees the Build button', (await p.page.locator('.open-buttons a:has-text("Build")').count()) === 1);
    const doc = await uiBuild(p.page);
    check('publisher (user role) build is not published: sees less than admin', doc?.state === 'failed' && doc.reason === 'smaller' && !doc.partial,
      `${doc?.entities} vs ${doc?.previousEntities}`);
    check('page explains the builder sees less', (await mainText(p.page)).includes('probably sees less'));
    await p.close();
  },

  async sharedQueries() {
    // SQL queries shared with everyone in the app: publishers write, viewers only read.
    const Q = '/servicesNS/nobody/delvecat/storage/collections/data/delvecat_queries';
    const doc = { _key: 'q-e2e', name: 'E2E shared query', sql: 'SELECT count(*) AS shared_n FROM entities', at: new Date().toISOString() };
    const post = (user) => fetch(`${MGMT}${Q}/batch_save?output_mode=json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`${user}:${USERS[user]}`).toString('base64'), 'Content-Type': 'application/json' },
      body: JSON.stringify([doc]),
    });
    const byViewer = await post('viewer');
    check('viewer cannot share a query', byViewer.status === 403 || byViewer.status === 401, `HTTP ${byViewer.status}`);
    const byPublisher = await post('publisher');
    check('publisher shares a query', byPublisher.ok, `HTTP ${byPublisher.status}`);
    const v = await session('viewer');
    await v.page.goto(app('#/sql'));
    await v.page.waitForSelector('button.btn-primary:has-text("Run"):not([disabled])', { timeout: 60000 });
    await v.page.click('.sql-side-tabs button:has-text("Saved")');
    let seen = false;
    try { await v.page.waitForSelector('.sql-schema button:has-text("E2E shared query")', { timeout: 15000 }); seen = true; } catch {}
    check('viewer sees the shared query', seen);
    check('viewer is not offered share or remove', (await v.page.locator('.sql-schema button:has-text("remove")').count()) === 0);
    if (seen) {
      await v.page.click('.sql-schema button:has-text("E2E shared query")');
      let ran = false;
      try { await v.page.waitForFunction(() => [...document.querySelectorAll('.sql-main th')].some((th) => th.textContent.trim().startsWith('shared_n')), null, { timeout: 30000 }); ran = true; } catch {}
      check('viewer runs the shared query', ran);
    }
    await v.close();
    const del = await rest('DELETE', `${Q}/q-e2e`, 'publisher');
    check('publisher removes the shared query', del.status < 300, `HTTP ${del.status}`);
  },

  async restCatalog() {
    // GET /services/delvecat/catalog: the catalog for scripts, with the caller's own access.
    const list = await rest('GET', '/services/delvecat/catalog?type=index&limit=5', 'viewer');
    check('REST catalog: viewer lists indexes', list.status === 200 && list.json?.results?.length > 0 && list.json.results.every((x) => x.type === 'index'),
      `HTTP ${list.status}, ${list.json?.total} indexes`);
    const id = list.json?.results?.[0]?.id;
    const one = id ? await rest('GET', `/services/delvecat/catalog?id=${encodeURIComponent(id)}`, 'viewer') : { status: 0 };
    check('REST catalog: one object with its relationships', one.status === 200 && one.json?.object?.id === id && Array.isArray(one.json?.incoming), `HTTP ${one.status}`);
    const search = await rest('GET', '/services/delvecat/catalog?type=savedSearch&limit=1000', 'viewer');
    const s = (search.json?.results || [])[0];
    const up = s ? await rest('GET', `/services/delvecat/catalog?upstream=${encodeURIComponent(s.id)}&depth=3`, 'viewer') : { status: 0 };
    check('REST catalog: upstream of a saved search', up.status === 200 && Array.isArray(up.json?.results), `HTTP ${up.status}, ${up.json?.total} found`);
    const bad = await rest('GET', '/services/delvecat/catalog?limit=0', 'viewer');
    check('REST catalog: a bad parameter says why', bad.status === 400 && /limit/.test(bad.json?.error || ''), `HTTP ${bad.status}`);
    const plain = await rest('GET', '/services/delvecat/catalog?type=index', 'plain');
    check('REST catalog: a user without the app role is refused', plain.status === 403, `HTTP ${plain.status}`);
  },

  async usedBy() {
    // An index other objects depend on: its Overview says what uses it, and Show impact
    // opens Lineage at that list.
    const list = (await rest('GET', '/services/delvecat/catalog?type=index&limit=1000', 'viewer')).json?.results || [];
    const first = ['_internal', 'main', '_audit'];
    list.sort((a, b) => (first.includes(b.name) ? 1 : 0) - (first.includes(a.name) ? 1 : 0));
    let target = null;
    for (const x of list.slice(0, 40)) {
      const down = await rest('GET', `/services/delvecat/catalog?downstream=${encodeURIComponent(x.id)}&depth=1&limit=1`, 'viewer');
      if ((down.json?.total || 0) > 0) { target = x; break; }
    }
    if (!target) { skipped.push('usedBy: no index anything depends on'); return; }
    const v = await session('viewer');
    await v.page.goto(app(`#/entity/${encodeURIComponent(target.id)}`));
    await v.page.waitForSelector('main h1', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    const used = (await v.page.locator('section:has(h2:text-is("Used by"))').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(`object page says what uses it (index ${target.name})`, /Used by \d/.test(used) && /Show impact/.test(used), used.slice(0, 120));
    await v.page.click('button:has-text("Show impact")');
    await sleep(1500);
    const below = await v.page.evaluate(() => {
      const list = document.querySelector('#impact');
      const head = document.querySelector('header.topbar');
      return list && head ? Math.round(list.getBoundingClientRect().top - head.getBoundingClientRect().bottom) : null;
    });
    const url = v.page.url().split('#')[1] || '';
    check('Show impact opens Lineage at the impact list, just below the header',
      /tab=lineage/.test(url) && /focus=impact/.test(url) && below !== null && below >= 0 && below < 200, `${url}: ${below}px below the header`);
    await v.page.locator('#impact a').first().click();
    await sleep(1500);
    const up = await v.page.locator('.lineage-controls select').first().inputValue().catch(() => '');
    check('the next object opens its own lineage afresh (upstream shown)', up !== '' && up !== '0', `Upstream ${up}`);
    check('Used by and Show impact without script errors', v.errors.length === 0, v.errors.join('; '));
    await v.close();
  },

  async splunkbase() {
    // The Splunkbase Version Catalog app's catalogue (its KV store collection) read by a
    // build and matched to the installed apps by folder name. Test records are seeded in
    // this disposable Splunk and removed afterwards; skipped when that app is not installed.
    const SB = '/servicesNS/nobody/splunkbase_version_catalog/storage/collections/data/splunkbase_catalog';
    if ((await rest('GET', SB)).status === 404) {
      skipped.push('splunkbase: the Splunkbase Version Catalog app is not installed');
      return;
    }
    const installed = Object.fromEntries((((await rest('GET', '/services/apps/local?count=0')).json || {}).entry || [])
      .map((e) => [e.name, e.content.version]));
    const now = Math.floor(Date.now() / 1000);
    const rec = (uid, appid, latest, extra = {}) => ({
      _key: String(uid), app_uid: uid, appid, title: appid, latest_version: latest,
      release_date: '2026-10-01T09:00:00Z', splunk_versions: '9.4,10.0,10.4', is_archived: false,
      archive_status: 'live', cloud_compatible: true, app_url: `https://splunkbase.splunk.com/app/${uid}/`,
      last_checked: now, ...extra,
    });
    const seeded = [
      rec(990001, 'python_upgrade_readiness_app', '99.0.0'), // newer than installed
      rec(990002, 'splunk-dashboard-studio', installed['splunk-dashboard-studio'] || '1.0.0'), // the same
      rec(990003, 'splunk_rapid_diag', '1.9.8', { is_archived: true, archive_status: 'archived' }),
      rec(990004, 'e2e_not_installed_here', '1.0.0'),
    ];
    const admin = { Authorization: 'Basic ' + Buffer.from(`admin:${USERS.admin}`).toString('base64') };
    const saved = await fetch(`${MGMT}${SB}/batch_save?output_mode=json`, {
      method: 'POST', headers: { ...admin, 'Content-Type': 'application/json' }, body: JSON.stringify(seeded),
    });
    check('setup: test records in the Splunkbase catalogue', saved.status < 300, `HTTP ${saved.status}`);
    const row = ((await oneshot('| delvecatbuild replacesmaller=true')).results || [])[0] || {};
    check('a build with the catalogue finishes', row.status === 'done', `${row.status} ${row.entities} objects`);
    const object = async (name) => {
      const list = (await rest('GET', `/services/delvecat/catalog?type=app&name=${encodeURIComponent(name)}&limit=50`, 'viewer')).json?.results || [];
      const hit = list.find((x) => x.name === name && x.instance !== 'es-e2e');
      return hit ? (await rest('GET', `/services/delvecat/catalog?id=${encodeURIComponent(hit.id)}&relationships=0`, 'viewer')).json?.object : null;
    };
    const checksOf = (o) => (o?.health?.checks || []).map((c) => c.check);
    const pura = await object('python_upgrade_readiness_app');
    const sb = pura?.properties?.splunkbase || {};
    check('installed app matched: Splunkbase has a newer version (a finding)',
      sb.latestVersion === '99.0.0' && sb.updateAvailable === true && checksOf(pura).includes('appUpdate'), JSON.stringify(sb).slice(0, 120));
    const studio = (await object('splunk-dashboard-studio'))?.properties?.splunkbase || {};
    check('an app at the latest version is not flagged', studio.updateAvailable === false, JSON.stringify(studio).slice(0, 100));
    check('an app archived on Splunkbase is a finding', checksOf(await object('splunk_rapid_diag')).includes('appArchived'));
    const summary = (await object('splunkbase_version_catalog'))?.properties?.splunkbaseCatalog || {};
    check('the catalogue app says what its catalogue holds',
      summary.apps === 4 && summary.installedHere === 3 && summary.updatesAvailable === 1 && summary.archived === 1, JSON.stringify(summary));
    if (pura) {
      const v = await session('viewer');
      await v.page.goto(app(`#/entity/${encodeURIComponent(pura.id)}`));
      await v.page.waitForSelector('main h1', { timeout: 60000 }).catch(() => {});
      await sleep(1500);
      const panel = (await v.page.locator('section:has(h2:text-is("Splunkbase"))').innerText().catch(() => '')).replace(/\s+/g, ' ');
      check('app page shows its Splunkbase release', /Newer version on Splunkbase: 99\.0\.0/.test(panel)
        && panel.includes(`Installed version ${installed.python_upgrade_readiness_app}`), panel.slice(0, 160));
      await v.page.goto(app('#/findings?check=appUpdate'));
      await v.page.waitForSelector('.tiles', { timeout: 60000 }).catch(() => {});
      await sleep(1500);
      const t = await mainText(v.page);
      check('Findings lists it as "Newer version on Splunkbase"', t.includes('Newer version on Splunkbase') && t.includes('99.0.0'));
      check('Splunkbase pages without script errors', v.errors.length === 0, v.errors.join('; '));
      await v.close();
    }
    for (const r of seeded) await rest('DELETE', `${SB}/${r._key}`);
  },

  async layout() {
    // Every page fits the window from phone to wide screen: no sideways scrolling of the
    // page (graphs and tables may scroll inside their own boxes).
    const a = await session('admin');
    const p = a.page;
    await p.goto(app('#/search?q=_internal&type=index'));
    await sleep(3000);
    const idx = await p.locator('main a[href*="entity/"]').first().getAttribute('href');
    const pages = ['', '#/search?q=index', idx, `${idx}?tab=lineage`, '#/schemas', '#/coverage', '#/health',
      '#/governance', '#/insights', '#/sql', '#/build'];
    for (const [w, h] of [[375, 812], [1280, 800], [2560, 1440]]) {
      await p.setViewportSize({ width: w, height: h });
      const wide = [];
      for (const hash of pages) {
        await p.goto(app(hash));
        await p.waitForSelector('main h1, main h2', { timeout: 30000 }).catch(() => {});
        await sleep(1500);
        const over = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (over > 0) wide.push(`${hash || 'home'} +${over}px`);
      }
      check(`${w}px wide: no page scrolls sideways`, wide.length === 0, wide.join(', '));
      // Above 25 sourcetypes the matrix is the default view, so ask for the network.
      await p.goto(app('#/schemas?mode=fields'));
      await sleep(2500);
      const net = (await p.locator('.network-svg').count()) ? await p.locator('.network-svg').first().boundingBox() : null;
      if (net) check(`${w}px wide: schema network between 640 and 1100px`, net.width >= 639 && net.width <= 1101, `${Math.round(net.width)}px`);
    }
    await a.close();
  },

  async nav() {
    const a = await session('admin');
    await a.page.goto(app('#/'));
    await a.page.waitForSelector('.menu-button', { timeout: 30000 });
    const menus = await a.page.locator('.topbar .nav .menu-button').allInnerTexts();
    check('menu bar groups pages into menus', ['Explore', 'Quality and risk', 'Analyse'].every((m) => menus.some((t) => t.startsWith(m))), menus.join(' | '));
    await a.page.click('.menu-button:has-text("Quality and risk")');
    check('Quality and risk lists Changes', (await a.page.locator('.menu-panel a:has-text("Changes")').count()) === 1);
    await a.page.keyboard.press('Escape');
    check('admin sees the Admin menu', (await a.page.locator('.open-buttons .menu-button:has-text("Admin")').count()) === 1);
    await a.page.keyboard.press('Control+k');
    await a.page.waitForSelector('.palette', { timeout: 5000 });
    await a.page.keyboard.type('governance');
    await a.page.keyboard.press('Enter');
    await a.page.waitForTimeout(800);
    check('Ctrl+K opens a page by name', /#\/governance/.test(a.page.url()), a.page.url());
    // The Go to dialog keeps focus inside, Escape closes it, and focus goes back.
    await a.page.focus('header .palette-button');
    await a.page.keyboard.press('Enter');
    await a.page.waitForSelector('.palette', { timeout: 5000 });
    for (let i = 0; i < 4; i++) await a.page.keyboard.press('Tab');
    const inside = await a.page.evaluate(() => !!document.activeElement.closest('.palette') || document.activeElement === document.body);
    await a.page.keyboard.press('Escape');
    await a.page.waitForTimeout(300);
    const back = await a.page.evaluate(() => document.activeElement.classList.contains('palette-button'));
    check('Go to keeps focus inside; Escape closes it, back on the button', inside && back && (await a.page.locator('.palette').count()) === 0,
      `inside ${inside}, back ${back}`);
    check('the header says when the catalog was built', /Built .*ago|Built just now/.test(await a.page.locator('.freshness').innerText().catch(() => '')));
    check('menu bar page errors', a.errors.length === 0, a.errors.join('; '));
    await a.close();
    const v = await session('viewer');
    await v.page.goto(app('#/'));
    await v.page.waitForSelector('.menu-button', { timeout: 30000 });
    check('viewer sees no Admin menu', (await v.page.locator('.open-buttons .menu-button:has-text("Admin")').count()) === 0);
    await v.close();
  },

  async schedule() {
    const name = encodeURIComponent('Licoryx Delvecat - scheduled build');
    const report = async () => (await rest('GET', `/servicesNS/nobody/delvecat/saved/searches/${name}`)).json?.entry?.[0]?.content;
    const shipped = await report();
    check('the app ships the scheduled build report, off', shipped && (shipped.disabled === true || shipped.disabled === '1'));
    const imp = (await rest('GET', `/servicesNS/nobody/delvecat/saved/searches/${encodeURIComponent('Licoryx Delvecat - scheduled import')}`)).json?.entry?.[0]?.content;
    check('the app ships the scheduled import report, off', imp && (imp.disabled === true || imp.disabled === '1') && /^\| delvecatimport index=/.test(imp.search || ''));
    const a = await session('admin');
    await a.page.goto(app('#/build'));
    await a.page.waitForSelector('.schedule-form', { timeout: 30000 });
    await a.page.selectOption('.schedule-form select >> nth=0', 'weekly');
    await a.page.selectOption('.schedule-form select >> nth=1', '1');
    await a.page.fill('.schedule-form input[type=time]', '03:30');
    await a.page.click('.schedule-form button[type=submit]');
    await a.page.waitForSelector('.schedule p.ok', { timeout: 20000 });
    const on = await report();
    check('Turn on schedules the report weekly with the chosen parts', on && !(on.disabled === true || on.disabled === '1') && on.cron_schedule === '30 3 * * 1' && /\| delvecatbuild parts=/.test(on.search),
      `${on?.cron_schedule} ${String(on?.search).slice(0, 60)}`);
    check('the page says when it runs', /every Monday at 03:30/.test(await a.page.locator('.schedule').innerText()));
    await a.page.click('.schedule button:has-text("Turn off")');
    await a.page.waitForFunction(() => /Scheduled builds are off/.test(document.querySelector('.schedule')?.textContent ?? ''), null, { timeout: 20000 });
    const off = await report();
    check('Turn off disables it again', off && (off.disabled === true || off.disabled === '1'));
    check('schedule page errors', a.errors.length === 0, a.errors.join('; '));
    await a.close();
  },

  // Under a Content-Security-Policy (R-40), as a hardening proxy might add one: Splunk 10.4
  // sets none on the app's page. The page gets what Splunk's own page needs (an inline
  // script, eval in its theme loader); workers get only what the app asks for: lazy page
  // chunks, the module worker and fetches work under 'self', and the SQL console needs
  // 'wasm-unsafe-eval' (and says so when it is missing).
  async csp() {
    const PAGE = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; worker-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; object-src 'none'; base-uri 'self'";
    const run = async (workerPolicy) => {
      const a = await session('viewer');
      await a.page.context().route('**/*', async (route) => {
        const r = await route.fetch().catch(() => null);
        if (!r) return route.continue();
        const headers = { ...r.headers() };
        if ((headers['content-type'] || '').includes('text/html')) headers['content-security-policy'] = PAGE;
        else if (/\.js(\?|$)/.test(route.request().url())) headers['content-security-policy'] = workerPolicy; // a worker's policy is its script's
        await route.fulfill({ response: r, headers });
      });
      const out = {};
      for (const [hash, sel] of [['#/', 'main h1'], ['#/graph', 'main h1'], ['#/datasize', 'main h1'], ['#/help', 'main h1']]) {
        await a.page.goto(app(hash));
        out[hash] = await a.page.waitForSelector(sel, { timeout: 60000 }).then(() => true, () => false);
      }
      await a.page.goto(app('#/sql?q=' + encodeURIComponent('SELECT type, count(*) AS n FROM entities GROUP BY type')));
      out.sql = await a.page.waitForFunction(() => /\d+ rows?|Could not start SQLite/.test(document.querySelector('main')?.innerText ?? ''), null, { timeout: 90000 })
        .then(() => mainText(a.page), () => 'timed out');
      out.errors = a.errors;
      await a.close();
      return out;
    };
    const ok = await run("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'");
    check('CSP: Home, object graph, data size and Help load as lazy chunks under script-src \'self\'', ok['#/'] && ok['#/graph'] && ok['#/datasize'] && ok['#/help']);
    check('CSP: the SQL console runs with \'wasm-unsafe-eval\'', /\d+ rows?/.test(ok.sql), ok.sql.slice(0, 120));
    const strict = await run("default-src 'self'; script-src 'self'; connect-src 'self'");
    check('CSP: without it the SQL console says what the policy needs', /Could not start SQLite/.test(strict.sql) && /wasm-unsafe-eval/.test(strict.sql), strict.sql.slice(0, 160));
    check('CSP: the rest still loads without it', strict['#/'] && strict['#/graph']);
  },

  async dryrun() {
    const before = (await pointer())?.generation;
    const r = await oneshot('| delvecatbuild dryrun=true');
    const row = (r.results || [])[0] || {};
    check('dry run builds without publishing', row.status === 'done' && row.dry_run === '1' && (await pointer())?.generation === before, `${row.entities} objects`);
  },

  async azure() {
    // Azure diagnostic settings imported on the Build page, compared with the Event Hub
    // inputs of the Microsoft Cloud Services add-on in the published catalog.
    const setting = (resource, name, hub, ns = 'acme-eh', logs = ['AuditEvent']) => ({
      id: resource === 'microsoft.aadiam' // Entra ID: a tenant setting, with no subscription
        ? `/providers/microsoft.aadiam/diagnosticSettings/${name}`
        : `/subscriptions/1111-2222/resourceGroups/rg-e2e/providers/${resource}/providers/microsoft.insights/diagnosticSettings/${name}`,
      name,
      properties: {
        logs: logs.map((category) => ({ category, enabled: true })),
        metrics: [{ category: 'AllMetrics', enabled: true }],
        eventHubAuthorizationRuleId: `/subscriptions/1111-2222/resourceGroups/rg-eh/providers/Microsoft.EventHub/namespaces/${ns}/authorizationrules/RootManageSharedAccessKey`,
        eventHubName: hub,
      },
    });
    const listed = async () => (await rest('GET', `${KV}?query=${encodeURIComponent('{"kind":"azureDiagnosticSetting"}')}`)).json || [];
    for (const d of await listed()) await rest('DELETE', `${KV}/${d._key}`); // a clean start
    const a = await session('admin');
    await a.page.goto(app('#/build'));
    await a.page.waitForSelector('#build-azure #azure-json', { timeout: 60000 });
    await sleep(1500);
    // An input the catalog has, if any: the settings below send to its hub.
    const hubCell = a.page.locator('#build-azure table:has(th:has-text("Fed by imported settings")) tbody tr td:nth-child(2) code').first();
    const hub = (await hubCell.count()) ? (await hubCell.innerText()).trim() : null;
    const importText = async (text) => {
      await a.page.fill('#azure-json', text);
      await a.page.click('#build-azure button:has-text("Import")');
      await sleep(2000);
      return (await a.page.locator('#build-azure').innerText()).replace(/\s+/g, ' ');
    };
    const kv = setting('Microsoft.KeyVault/vaults/kvmgt', 'keyvaultlogs', 'keyvault-logs', 'acme-eh', ['AuditEvent', 'AzurePolicyEvaluationDetails']);
    let t = await importText(JSON.stringify(kv, null, 2));
    check('import: the Key Vault setting is listed', /Imported 1 diagnostic setting: keyvaultlogs/.test(t) && t.includes('kvmgt') && t.includes('keyvault-logs'));
    check('import: a hub no input reads is flagged', t.includes('No input reads it'));
    const docs = await listed();
    const raw = JSON.stringify(docs);
    check('import: kept in the app\'s KV store without the subscription id', docs.length === 1 && docs[0]._key.startsWith('azdiag-') && !raw.includes('1111-2222') && !/RootManageSharedAccessKey\/|\/subscriptions\//.test(raw), docs[0]?._key);
    if (hub) {
      const [ns, name] = hub.split('/');
      t = await importText(JSON.stringify({ value: [setting('microsoft.aadiam', 'to-splunk', name, ns, ['SignInLogs'])] }));
      check(`import: a setting sending to ${hub} shows the input that reads it`, t.includes('to-splunk') && t.includes('Read by Splunk'));
      const row = (await a.page.locator(`#build-azure table:has(th:has-text("Fed by imported settings")) tr:has(code:has-text("${hub}"))`).first().innerText()).replace(/\s+/g, ' ');
      check('inputs table names the setting feeding the input', row.includes('to-splunk'), row.slice(0, 120));
      // In the catalog too: search, the input's relationships, lineage and Findings.
      const inputId = await a.page.locator(`#build-azure table:has(th:has-text("Fed by imported settings")) tr:has(code:has-text("${hub}")) td a`).first().getAttribute('href');
      await a.page.goto(app('#/search?q=keyvault-logs'));
      await a.page.waitForSelector('main :text("keyvaultlogs (kvmgt)")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('search: an event hub name finds the setting that sends to it', t.includes('keyvaultlogs (kvmgt)') && t.includes('Azure Diagnostic Setting'));
      await a.page.goto(app(`${inputId}?tab=relationships&view=list`));
      await a.page.waitForSelector('main :text("Fed by")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: the input is fed by the setting, and uses its Entra tenant', /Fed by \(1\) AZURE DIAGNOSTIC SETTING to-splunk/i.test(t) && /AZURE TENANT/i.test(t), t.slice(t.indexOf('Fed by'), t.indexOf('Fed by') + 160));
      const inst = decodeURIComponent(inputId.replace(/^#\/entity\//, '')).split(':')[0];
      await a.page.goto(app(`#/entity/${encodeURIComponent(`${inst}:azureDiagnosticSetting:Entra ID (tenant)/to-splunk`)}?tab=relationships&view=list`));
      await a.page.waitForSelector('main :text("Fed by")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: the setting is fed by its categories switched on', /Fed by \(2\)/.test(t) && /AZURE DIAGNOSTIC CATEGORY SignInLogs/i.test(t) && /AZURE DIAGNOSTIC CATEGORY AllMetrics/i.test(t), t.slice(t.indexOf('Fed by'), t.indexOf('Fed by') + 160));
      check('object page: the setting feeds its event hub and is of its resource type', new RegExp(`AZURE EVENT HUB ${hub.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).test(t) && /AZURE RESOURCE TYPE Entra ID \(tenant\) \(microsoft\.aadiam\)/.test(t), t.slice(t.indexOf('Feeds'), t.indexOf('Feeds') + 300));
      await a.page.goto(app(`#/entity/${encodeURIComponent(`${inst}:azureDiagnosticSetting:rg-e2e/kvmgt/keyvaultlogs`)}?tab=relationships&view=list`));
      await a.page.waitForSelector('main :text("AZURE RESOURCE GROUP")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: the Key Vault setting has its event hub, resource group and resource type', /AZURE EVENT HUB acme-eh\/keyvault-logs/.test(t) && /AZURE RESOURCE GROUP rg-e2e \(resource group\)/.test(t) && /AZURE RESOURCE TYPE Key Vault \(Microsoft\.KeyVault\/vaults\)/.test(t), t.slice(t.indexOf('Relationships'), t.indexOf('Relationships') + 400));
      await a.page.goto(app(`#/entity/${encodeURIComponent(`${inst}:azureEventHub:${hub}`)}?tab=relationships&view=list`));
      await a.page.waitForSelector('main :text("AZURE DIAGNOSTIC SETTING")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: the event hub is fed by the setting and read by the input', /AZURE DIAGNOSTIC SETTING to-splunk/.test(t) && /INPUT mscs_azure_event_hub:\/\//.test(t), t.slice(t.indexOf('Relationships'), t.indexOf('Relationships') + 400));
      await a.page.goto(app('#/search?q=rg-e2e'));
      await a.page.waitForSelector('main :text("rg-e2e (resource group)")', { timeout: 30000 }).catch(() => {});
      check('search: finds the resource group', (await mainText(a.page)).includes('rg-e2e (resource group)'));
      await a.page.goto(app(`${inputId}?tab=lineage`));
      await a.page.waitForSelector('main :text("Depends on")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('lineage: the setting is upstream of the input', /Azure Diagnostic Setting/i.test(t));
      await a.page.goto(app('#/findings'));
      await a.page.waitForSelector('main :text("keyvaultlogs")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('findings: the setting no input reads', t.includes('keyvaultlogs') && t.includes('No input reads it'));
      await a.page.goto(app('#/build'));
      await a.page.waitForSelector('#build-azure #azure-json', { timeout: 60000 });
      await sleep(1500);
    } else skipped.push('azure: matched input (no Event Hub input in the catalog)');
    t = await importText(JSON.stringify({ ...kv, properties: { ...kv.properties, note: 'Endpoint=sb://x/;SharedAccessKeyName=a;SharedAccessKey=abc' } }));
    check('import: text with a key is refused', /refused|key/i.test(t) && (await listed()).length === (hub ? 2 : 1));
    // Categories switched off are kept as off; with every one off the setting sends nothing.
    const off = setting('Microsoft.Storage/storageAccounts/acmelogs', 'nothing-on', 'keyvault-logs', 'acme-eh', []);
    off.properties.logs = [{ category: 'StorageRead', enabled: false }, { categoryGroup: 'allLogs', enabled: 'false' }];
    off.properties.metrics = [{ category: 'Transaction', enabled: false }];
    t = await importText(JSON.stringify(off));
    const offRow = (await a.page.locator('#build-azure tr:has-text("nothing-on")').first().innerText()).replace(/\s+/g, ' ');
    check('categories: switched-off ones are listed as off, and a setting with none on sends nothing',
      /On: none/.test(offRow) && /Off: StorageRead, allLogs \(group\), Transaction/.test(offRow) && offRow.includes('No category enabled'), offRow.slice(0, 160));
    const offDoc = (await listed()).find((d) => d.name === 'nothing-on');
    check('categories: on and off are kept in the KV store', JSON.stringify(offDoc?.logsOff) === '["StorageRead","allLogs"]' && JSON.stringify(offDoc?.metricsOff) === '["Transaction"]' && offDoc?.logs?.length === 0);
    await a.page.reload();
    await a.page.waitForSelector('#build-azure table.azure-table', { timeout: 60000 });
    await sleep(1500);
    t = (await a.page.locator('#build-azure').innerText()).replace(/\s+/g, ' ');
    check('imported settings are still there after a reload', t.includes('keyvaultlogs'));
    check('page errors', a.errors.length === 0, a.errors.join('; '));

    const v = await session('viewer');
    await v.page.goto(app('#/build'));
    await v.page.waitForSelector('#build-azure', { timeout: 60000 }).catch(() => {});
    await sleep(2000);
    const vt = (await v.page.locator('#build-azure').innerText().catch(() => '')).replace(/\s+/g, ' ');
    const vForm = await v.page.locator('#azure-json').count();
    await v.page.goto(app('#/search?type=azureDiagnosticSetting'));
    await v.page.waitForSelector('main :text("keyvaultlogs (kvmgt)")', { timeout: 30000 }).catch(() => {});
    check('viewer: finds the imported settings in search', (await mainText(v.page)).includes('keyvaultlogs (kvmgt)'));
    await v.page.goto(app('#/build'));
    await v.page.waitForSelector('#build-azure', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    check('viewer: no import form or Remove button', vForm === 0 && (await v.page.locator('#build-azure button:has-text("Remove")').count()) === 0, vt ? 'sees the list' : 'no section');
    const vw = await fetch(`${MGMT}${KV}`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`viewer:${USERS.viewer}`).toString('base64'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ _key: 'azdiag-e2e-viewer', kind: 'azureDiagnosticSetting', name: 'x' }),
    });
    check('viewer: the KV store refuses their writes', vw.status === 403 || vw.status === 401, `HTTP ${vw.status}`);
    await v.close();

    // Remove cleans up (the confirm dialog is accepted).
    a.page.on('dialog', (d) => void d.accept());
    while (await a.page.locator('#build-azure button:has-text("Remove")').count()) {
      await a.page.locator('#build-azure button:has-text("Remove")').first().click();
      await sleep(1500);
    }
    check('Remove deletes the imported settings', (await listed()).length === 0);
    await a.page.goto(app('#/search?q=keyvault-logs'));
    await sleep(3000);
    check('removed settings leave the catalog', !(await mainText(a.page)).includes('keyvaultlogs (kvmgt)'));
    await a.close();
  },

  async restexposure() {
    const fs = require('fs');
    // REST definitions (restmap.conf) and Splunk Web expose rules: the part builds in the app
    // (a dry run: nothing published), and the page shows the published catalog's.
    const r = await oneshot('| delvecatbuild dryrun=true replacesmaller=true parts=restExposure');
    const row = (r.results || [])[0] || {};
    check('in-app build of the part (dry run)', row.status === 'done' && Number(row.entities) > 0, `${row.entities} objects`);
    const a = await session('admin');
    await a.page.goto(app('#/rest-exposure'));
    await a.page.waitForSelector('main :text("Collection result")', { timeout: 60000 }).catch(() => {});
    await sleep(1500);
    let t = await mainText(a.page);
    const demo = t.includes('/services/example/assets');
    if (!demo) {
      skipped.push('restexposure: page checks (the published catalog is not the demo catalog)');
      check('page: loads with a collection result', /Collection result/.test(t) && /restmap\.conf/.test(t), t.slice(0, 200));
      await a.close();
      return;
    }
    check('page: collection result per stack and source', /Acme search head restmap\.conf complete for the visible scope 5/.test(t) && /web\.conf \[expose:\*\] complete for the visible scope 4/.test(t), t.slice(t.indexOf('Collection result'), t.indexOf('Collection result') + 300));
    check('page: counts definitions, rules and rows apart', /5 REST definitions · 4 Web rules · 6 rows in the combined table, 2 of them matches/.test(t));
    check('combined: exact match with GET by default and its handler', /\/services\/example\/assets admin_external:assets catalogue_app example\/assets GET \(default\) Exact match/.test(t));
    check('combined: cross-app wildcard flagged for review', /Wildcard match pattern catalogue\/\*\* matches catalogue\/status \(rule in another app: review\)/.test(t));
    check('combined: unmatched rule and route, and an indeterminate stanza', t.includes('Web rule without observed REST definition') && t.includes('No observed Web match') && t.includes('Indeterminate'));
    await a.page.selectOption('main label:has-text("Method") select', 'POST');
    await sleep(800);
    t = await mainText(a.page);
    check('filter: method POST', /2 rows in the combined table, 1 of them matches/.test(t), t.match(/\d+ REST definitions?[^.]*matches/)?.[0]);
    const [csv] = await Promise.all([a.page.waitForEvent('download', { timeout: 30000 }), a.page.click('main button:has-text("Download CSV")')]);
    const csvText = fs.readFileSync(await csv.path(), 'utf8').replace(/^\ufeff/, '');
    const lines = csvText.trim().split('\n');
    check('CSV: the filtered rows with the columns asked for', lines.length === 3 && /^"Stack","REST app","Route","Handler","Web app","Pattern","Methods","Match","Reason","Coverage"/.test(lines[0]), lines[0]);
    const [json] = await Promise.all([a.page.waitForEvent('download', { timeout: 30000 }), a.page.click('main button:has-text("Download evidence (JSON)")')]);
    const ev = JSON.parse(fs.readFileSync(await json.path(), 'utf8'));
    check('JSON: source evidence for the filtered rows', ev.rows.length === 2 && ev.rows.every((x) => x.web && x.web.properties.pattern) && ev.coverage.length === 1);
    await a.page.goto(app('#/rest-exposure?view=rest'));
    await sleep(1500);
    t = await mainText(a.page);
    check('REST definitions view', t.includes('admin_external:assets') && t.includes('capability.post=edit_settings') && t.includes('unresolved member saved-searches'), t.slice(0, 400));
    await a.page.goto(app('#/rest-exposure?view=web'));
    await sleep(1500);
    t = await mainText(a.page);
    check('Web rules view: methods as written and normalised', /expose:status_any_app catalogue\/\*\* get, post,GET GET POST configured/.test(t), t.slice(t.indexOf('expose:status_any_app'), t.indexOf('expose:status_any_app') + 120));
    await a.page.click('main a:has-text("expose:asset_collection")');
    await a.page.waitForSelector('main :text("Relationships")', { timeout: 30000 }).catch(() => {});
    await a.page.goto(a.page.url().replace(/(\?.*)?$/, '?tab=relationships&view=list'));
    await sleep(2000);
    t = await mainText(a.page);
    check('object page: the rule grants access to the REST definition', /Grants access to \(1\) REST DEFINITION admin:catalogue/i.test(t) || /REST DEFINITION admin:catalogue \(\/example\/assets\)/.test(t), t.slice(t.indexOf('Relationships'), t.indexOf('Relationships') + 300));
    check('page errors', a.errors.length === 0, a.errors.join('; ').slice(0, 200));
    await a.close();
    const v = await session('viewer');
    await v.page.goto(app('#/rest-exposure'));
    await v.page.waitForSelector('main :text("Collection result")', { timeout: 60000 }).catch(() => {});
    check('viewer: sees the page', (await mainText(v.page)).includes('/services/example/assets'));
    await v.close();
  },

  async resourcegraph() {
    // An Azure Resource Graph input of the Microsoft Cloud Services add-on: its query shows
    // as code, the tables it reads are listed, and its query words find it in Search.
    const id = 'acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_resource://ACME_RG_Production';
    const a = await session('admin');
    await a.page.goto(app(`#/entity/${encodeURIComponent(id)}`));
    await a.page.waitForSelector('main :text("Azure Resource Graph query (KQL)")', { timeout: 60000 }).catch(() => {});
    await sleep(1000);
    const t = await mainText(a.page);
    if (!t.includes('ACME_RG_Production') || t.includes('No object with id')) {
      skipped.push('resourcegraph: the published catalog is not the demo catalog');
      await a.close();
      return;
    }
    check('input page: the query as code', /Azure Resource Graph query \(KQL\) resourcechanges \| union healthresourcechanges/.test(t), t.slice(0, 300));
    check('input page: service, account and tables read', t.includes('Azure Resource Graph') && t.includes('prod_app') && /Resource Graph tables read\s*resourcechanges\s*healthresourcechanges/.test(t), t.slice(t.indexOf('Microsoft'), t.indexOf('Microsoft') + 400));
    check('input page: who wrote it is not kept', !t.includes('wilma.example'));
    await a.page.screenshot({ path: process.env.E2E_SHOT || '/tmp/rg.png', fullPage: true }).catch(() => {});
    await a.page.goto(app('#/search?q=healthresourcechanges'));
    await a.page.waitForSelector('main :text("ACME_RG_Production")', { timeout: 30000 }).catch(() => {});
    check('search: a table its query reads finds it', (await mainText(a.page)).includes('mscs_azure_resource://ACME_RG_Production'));
    // The Azure subscription it reads: an object, member of its account's tenant, used by
    // every input that names it.
    await a.page.goto(app(`#/entity/${encodeURIComponent('acme:azureSubscription:9a8b7c6d-1111-2222-3333-444455556666')}?tab=relationships&view=list`));
    await a.page.waitForSelector('main :text("Member of")', { timeout: 30000 }).catch(() => {});
    await sleep(1500);
    const st = await mainText(a.page);
    check('subscription: member of its tenant, used by its input', /Member of \(1\)\s*AZURE TENANT/i.test(st) && st.includes('mscs_azure_resource://ACME_RG_Production'), st.slice(st.indexOf('Relationships'), st.indexOf('Relationships') + 400));
    await a.page.screenshot({ path: (process.env.E2E_SHOT || '/tmp/rg.png').replace(/\.png$/, '-subscription.png'), fullPage: true }).catch(() => {});
    check('page errors', a.errors.length === 0, a.errors.join('; ').slice(0, 200));
    await a.close();
  },

  async timsubscriptions() {
    // ES Threat Intelligence Management subscriptions, on the sources they subscribe to. The
    // in-app build skips the part where ES has no TIM (this test Splunk has none).
    const r = await oneshot('| delvecatbuild dryrun=true replacesmaller=true parts=enterpriseSecurity');
    const row = (r.results || [])[0] || {};
    check('in-app ES build with no TIM (dry run)', row.status === 'done', `${row.status} ${row.entities} objects`);
    const a = await session('admin');
    await a.page.goto(app(`#/entity/${encodeURIComponent('acme:threatIntelSource:nist')}`));
    await a.page.waitForSelector('main :text("TIM subscriptions")', { timeout: 60000 }).catch(() => {});
    await sleep(1000);
    let t = await mainText(a.page);
    if (!t.includes('Subscription for nist')) {
      skipped.push('timsubscriptions: the published catalog is not the demo catalog');
      await a.close();
      return;
    }
    check('source page: the subscription, its status and dates', /Subscribed in TIM\s*Yes/.test(t) && t.includes('SUBSCRIBED') && t.includes('tenant1'), t.slice(t.indexOf('Properties'), t.indexOf('Properties') + 400));
    await a.page.screenshot({ path: process.env.E2E_SHOT || '/tmp/tim.png', fullPage: true }).catch(() => {});
    await a.page.goto(app(`#/entity/${encodeURIComponent('acme:threatIntelSource:tim_osint')}`));
    await a.page.waitForSelector('main :text("TIM subscriptions")', { timeout: 30000 }).catch(() => {});
    t = await mainText(a.page);
    check('source page: an unsubscribed source with its indicator counts', /Subscribed in TIM\s*No/.test(t) && t.includes('UNSUBSCRIBED') && /Indicators\s*75/.test(t), t.slice(t.indexOf('Properties'), t.indexOf('Properties') + 400));
    await a.page.goto(app('#/search?q=UNSUBSCRIBED'));
    await a.page.waitForSelector('main :text("tim_osint")', { timeout: 30000 }).catch(() => {});
    check('search: the status finds the source', (await mainText(a.page)).includes('tim_osint'));
    // An ES intelligence download (threatlist://): its settings, the source it feeds and the
    // stored credential it uses.
    await a.page.goto(app(`#/entity/${encodeURIComponent('acme:input:SA-ThreatIntelligence/threatlist://acme_blocklist')}`));
    await a.page.waitForSelector('main :text("Intelligence download")', { timeout: 30000 }).catch(() => {});
    await sleep(1000);
    t = await mainText(a.page);
    check('intelligence download: its settings', t.includes('Intelligence Downloads') && /TAXII 2 version\s*2\.1/.test(t) && /Site user realm \(stored credential\)\s*acme_taxii/.test(t) && t.includes('taxii.example.com/api2/collections/…/objects/') && !t.includes('s3cret'), t.slice(t.indexOf('Properties'), t.indexOf('Properties') + 500));
    await a.page.screenshot({ path: (process.env.E2E_SHOT || '/tmp/tim.png').replace(/\.png$/, '-download.png'), fullPage: true }).catch(() => {});
    await a.page.goto(a.page.url().replace(/(\?.*)?$/, '?tab=relationships&view=list'));
    await sleep(2000);
    t = await mainText(a.page);
    check('intelligence download: feeds its source, uses the stored credential', /THREAT INTEL SOURCE\s*acme_blocklist/i.test(t) && /acme_taxii/.test(t), t.slice(t.indexOf('Relationships'), t.indexOf('Relationships') + 400));
    await a.page.goto(app('#/search?q=svc_taxii'));
    await a.page.waitForSelector('main :text("acme_blocklist")', { timeout: 30000 }).catch(() => {});
    check('search: the site user finds the download', (await mainText(a.page)).includes('threatlist://acme_blocklist'));
    check('page errors', a.errors.length === 0, a.errors.join('; ').slice(0, 200));
    await a.close();
  },

  async tenants() {
    // Azure tenant names imported as CSV on the Build page name the catalog's tenants.
    const listed = async () => (await rest('GET', `${KV}?query=${encodeURIComponent('{"kind":"azureTenantName"}')}`)).json || [];
    for (const d of await listed()) await rest('DELETE', `${KV}/${d._key}`); // a clean start
    const a = await session('admin');
    await a.page.goto(app('#/build'));
    await a.page.waitForSelector('#build-azure-tenants #azure-tenants-csv', { timeout: 60000 });
    await sleep(2000);
    const tid = await a.page.locator('#build-azure-tenants p:has-text("No name yet") code').first().innerText({ timeout: 5000 }).catch(() => '');
    const other = '99999999-8888-7777-6666-555555555555';
    const csv = `tenant_id,tenant_name,owner\n${tid || '11111111-2222-3333-4444-555555555555'},E2E Contoso,ops\n${other},Elsewhere,ops\n22222222-3333-4444-5555-666666666666,boss@contoso.com,ops`;
    await a.page.fill('#azure-tenants-csv', csv);
    await a.page.click('#build-azure-tenants button:has-text("Import")');
    await a.page.waitForSelector('#build-azure-tenants :text("Imported 2 tenant names")', { timeout: 30000 }).catch(() => {});
    let t = (await a.page.locator('#build-azure-tenants').innerText()).replace(/\s+/g, ' ');
    check('import: names read, the email one refused', t.includes('Imported 2 tenant names') && /email address/.test(t), t.slice(0, 300));
    const docs = await listed();
    check('KV: id and name only', docs.length === 2 && docs.every((d) => Object.keys(d).filter((k) => !['_key', '_user', 'kind', 'tenantId', 'name', 'by', 'at'].includes(k)).length === 0)
      && !JSON.stringify(docs).includes('@') && !JSON.stringify(docs).includes('ops'), JSON.stringify(docs).slice(0, 200));
    check('panel: a name for no tenant in the catalog', /Elsewhere 99999999-8888-7777-6666-555555555555 no: no input or account names it/.test(t));
    if (tid) {
      check('panel: the tenant in the catalog is named', new RegExp(`E2E Contoso ${tid} yes`).test(t), t.slice(0, 300));
      await a.page.goto(app('#/search?q=E2E%20Contoso'));
      await a.page.waitForSelector('main :text("E2E Contoso (Azure tenant)")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('search: the tenant is found by its name', t.includes('E2E Contoso (Azure tenant)') && t.includes('Azure Tenant'));
      const href = await a.page.locator('main a:has-text("E2E Contoso (Azure tenant)")').first().getAttribute('href');
      await a.page.goto(app(href.slice(href.indexOf('#'))));
      await a.page.waitForSelector('main :text("Tenant name imported by")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: tenant name and id', /Tenant name E2E Contoso/.test(t) && t.includes('E2E Contoso (Azure tenant)') && t.includes(tid), t.slice(0, 200));
      const url = a.page.url();
      await a.page.goto(url.replace(/(\?.*)?$/, '?tab=relationships&view=list'));
      await a.page.waitForSelector('main :text("Used by")', { timeout: 30000 }).catch(() => {});
      t = await mainText(a.page);
      check('object page: used by its inputs or accounts', /Used by \(\d+\)/.test(t), t.slice(t.indexOf('Used by'), t.indexOf('Used by') + 160));
      // Relationships: the input uses the tenant, shown by name; an imported diagnostic setting
      // its input reads uses that tenant too.
      const inputHref = await a.page.locator('main a:has-text("mscs_azure_event_hub://")').first().getAttribute('href').catch(() => null);
      if (inputHref) {
        await a.page.goto(app(`${inputHref.slice(inputHref.indexOf('#')).replace(/\?.*$/, '')}?tab=relationships&view=list`));
        await a.page.waitForSelector('main :text("Uses")', { timeout: 30000 }).catch(() => {});
        t = await mainText(a.page);
        check('relationships: the input uses the tenant, by name', /AZURE TENANT E2E Contoso \(Azure tenant\)/.test(t), t.slice(t.indexOf('Uses'), t.indexOf('Uses') + 160));
        const listedSettings = async () => (await rest('GET', `${KV}?query=${encodeURIComponent('{"kind":"azureDiagnosticSetting"}')}`)).json || [];
        for (const d of await listedSettings()) await rest('DELETE', `${KV}/${d._key}`);
        await a.page.goto(app('#/build'));
        await a.page.waitForSelector('#build-azure #azure-json', { timeout: 60000 });
        await sleep(1500);
        await a.page.fill('#azure-json', JSON.stringify({
          id: '/providers/microsoft.aadiam/diagnosticSettings/tenant-e2e', name: 'tenant-e2e',
          properties: { logs: [{ category: 'SignInLogs', enabled: true }], eventHubAuthorizationRuleId: '/subscriptions/1111-2222/resourceGroups/rg-eh/providers/Microsoft.EventHub/namespaces/acme-eh/authorizationrules/RootManageSharedAccessKey', eventHubName: 'aad-signins' },
        }));
        await a.page.click('#build-azure button:has-text("Import")');
        await a.page.waitForSelector('#build-azure :text("Imported 1 diagnostic setting")', { timeout: 30000 }).catch(() => {});
        await sleep(2000);
        const inst = decodeURIComponent(inputHref.replace(/^.*#\/entity\//, '').replace(/\?.*$/, '')).split(':')[0];
        await a.page.goto(app(`#/entity/${encodeURIComponent(`${inst}:azureDiagnosticSetting:Entra ID (tenant)/tenant-e2e`)}?tab=relationships&view=list`));
        await a.page.waitForSelector('main :text("Uses")', { timeout: 30000 }).catch(() => {});
        t = await mainText(a.page);
        check('relationships: the diagnostic setting uses the tenant of its input', /Uses \(1\) AZURE TENANT E2E Contoso \(Azure tenant\)/.test(t), t.slice(t.indexOf('Uses'), t.indexOf('Uses') + 160));
        await a.page.goto(app('#/search?q=E2E%20Contoso'));
        await a.page.waitForSelector('main :text("tenant-e2e")', { timeout: 30000 }).catch(() => {});
        t = await mainText(a.page);
        check('search: the tenant name finds the setting too', t.includes('tenant-e2e (Entra ID (tenant))'));
        for (const d of await listedSettings()) await rest('DELETE', `${KV}/${d._key}`);
      } else skipped.push('tenants: relationships (no Event Hub input uses the tenant)');
      await a.page.goto(app('#/build'));
      await a.page.waitForSelector('#build-azure-tenants #azure-tenants-csv', { timeout: 60000 });
      await sleep(1500);
    } else skipped.push('tenants: named tenant (no Azure tenant in the catalog)');
    // Text with a secret is refused whole.
    await a.page.fill('#azure-tenants-csv', `${other},Again\nclient_secret,abc`);
    await a.page.click('#build-azure-tenants button:has-text("Import")');
    await sleep(1500);
    t = (await a.page.locator('#build-azure-tenants').innerText()).replace(/\s+/g, ' ');
    check('secret text refused, nothing saved', /key, secret or password/.test(t) && (await listed()).every((d) => d.name !== 'Again'));

    // A viewer sees the names, with no import form or Remove.
    const v = await session('viewer');
    await v.page.goto(app('#/build'));
    await v.page.waitForSelector('#build-azure-tenants', { timeout: 60000 }).catch(() => {});
    await sleep(2000);
    const vt = (await v.page.locator('#build-azure-tenants').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check('viewer: sees the names, no import form or Remove', vt.includes('Elsewhere') && (await v.page.locator('#azure-tenants-csv').count()) === 0
      && (await v.page.locator('#build-azure-tenants button:has-text("Remove")').count()) === 0, vt.slice(0, 160));
    await v.close();

    a.page.on('dialog', (d) => void d.accept());
    while (await a.page.locator('#build-azure-tenants button:has-text("Remove")').count()) {
      await a.page.locator('#build-azure-tenants button:has-text("Remove")').first().click();
      await sleep(1500);
    }
    check('Remove deletes the imported names', (await listed()).length === 0);
    if (tid) {
      await a.page.goto(app('#/search?q=E2E%20Contoso'));
      await sleep(3000);
      check('removed names leave the catalog', !(await mainText(a.page)).includes('E2E Contoso (Azure tenant)'));
    }
    await a.close();
  },
};

(async () => {
  browser = await chromium.launch();
  for (const [name, fn] of Object.entries(sections)) {
    if (ONLY && !ONLY.has(name)) continue;
    console.log(`\n== ${name}`);
    try { await fn(); } catch (e) { check(`${name}: ran without crashing`, false, e.message.split('\n')[0]); }
  }
  await browser.close();
  const failed = results.filter((r) => !r.ok);
  if (skipped.length) console.log(`skipped: ${skipped.join(', ')}`);
  console.log(`\n${results.length - failed.length} passed, ${failed.length} failed`);
  process.exit(failed.length ? 1 : 0);
})();
