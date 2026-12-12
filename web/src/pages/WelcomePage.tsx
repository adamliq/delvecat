import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import welcomeArt from "../assets/delvecat-welcome.webp";
import { useCatalogState } from "../lib/CatalogContext";
import { OBSERVED_TYPES } from "../lib/labels";
import { MENUS } from "../lib/nav";
import { searchPath } from "../lib/routes";
import { canBuild } from "../lib/splunkBuild";
import { IN_SPLUNK } from "../lib/splunkSource";

/** What each area of the menu bar answers, in the order of MENUS. */
const AREA_QUESTIONS: Record<string, { title: string; question: string }> = {
  explore: { title: "Find and trace", question: "What is there, what does it hold, where does its data come from and what uses it? SQL answers the rest." },
  platform: { title: "Platform", question: "Which servers run Splunk, how much data does each stack hold, and how does it flow?" },
  quality: { title: "Health", question: "What is broken, what is at risk, what changed, and how well is it documented?" },
  security: { title: "Security", question: "Which attacks can your detections see, who can reach sensitive data, and what is exposed over REST?" },
};
/** How many links each area card shows; the menu bar has the rest. */
const AREA_LINKS = 5;
/** Remembered once someone has seen the welcome page or dismissed its invitation. */
export const WELCOME_SEEN_KEY = "delvecat.welcomeSeen";
export function markWelcomeSeen(): void {
  try { localStorage.setItem(WELCOME_SEEN_KEY, "1"); } catch { /* storage blocked: it is only a reminder */ }
}
export function welcomeSeen(): boolean {
  try { return localStorage.getItem(WELCOME_SEEN_KEY) === "1"; } catch { return true; }
}

/** The first page: what Delvecat is and how to start. Shown when no catalog is loaded,
 * and at /welcome at any time. `problem` is why no catalog could be shown. */
export function WelcomePage({ problem }: { problem?: string }) {
  const { state } = useCatalogState();
  const ready = state.status === "ready";
  // In Splunk, only those who may build (delvecat_publisher, admins) are offered the Build page.
  const [builder, setBuilder] = useState(false);
  useEffect(() => {
    if (IN_SPLUNK) void canBuild().then(setBuilder);
  }, []);
  useEffect(() => { if (ready) markWelcomeSeen(); }, [ready]);
  return (
    <div className="welcome">
      <img
        className="welcome-art"
        src={welcomeArt}
        width={800}
        height={800}
        alt="Delvecat: a lilac Burmese cat named Max, in a caving helmet, climbs down a rope into a cave, its headlamp lighting green crystals."
      />
      <div className="welcome-text">
        <h1>Welcome to Delvecat</h1>
        <p className="lede">
          A catalog of everything in your Splunk: indexes, sourcetypes, searches, dashboards, detections, apps and
          servers, and how they depend on each other.
        </p>
        <ul className="welcome-points">
          <li><strong>Find</strong> any object and see what it is, who owns it and how healthy it is.</li>
          <li><strong>Trace</strong> where data comes from and what uses it, before you change or remove it.</li>
          <li><strong>Read-only</strong>: Delvecat never changes Splunk, and keeps no passwords or tokens.</li>
        </ul>

        {ready ? (
          <>
            <CatalogNumbers />
            <p className="welcome-actions">
              <Link className="btn btn-primary" to="/">Catalog overview</Link>
              <Link className="btn" to="/search">Browse the catalog</Link>
              <Link className="btn" to="/help">Help</Link>
            </p>
          </>
        ) : (
          <section aria-labelledby="welcome-start">
            <h2 id="welcome-start">No catalog loaded</h2>
            {problem && <p className="error" role="alert">{problem}</p>}
            {IN_SPLUNK && builder ? (
              <>
                <p>To start, build the catalog of this Splunk.</p>
                <p className="welcome-actions">
                  <Link className="btn btn-primary" to="/build">Build the catalog</Link>
                </p>
                <p className="muted">
                  You can also publish one from a command line with <code>delvecat-ingest publish</code>.
                </p>
              </>
            ) : IN_SPLUNK ? (
              <p>
                Ask a Splunk admin to build the catalog: it needs someone with the <code>delvecat_publisher</code>{" "}
                role. To read it once it is there, you need the <code>delvecat_user</code> role.
              </p>
            ) : (
              <p>
                To start, use <strong>Load catalog</strong> at the top to open a <code>catalog.json</code> produced
                by <code>delvecat-ingest</code>. The file is read in your browser and is not uploaded.
              </p>
            )}
          </section>
        )}
      </div>
      {ready && <GettingStarted builder={IN_SPLUNK && builder} />}
    </div>
  );
}

/** The loaded catalog in one line: objects, relationships, stacks and those with problems. */
function CatalogNumbers() {
  const { state } = useCatalogState();
  const catalog = state.status === "ready" ? state.catalog : undefined;
  const entities = catalog?.entities ?? [];
  if (!entities.length) return null;
  const stacks = catalog?.bundle?.instances?.length ?? 0;
  const problems = entities.reduce((n, e) => n + (e.health && e.health.status !== "ok" ? 1 : 0), 0);
  // Counted as the overview counts them: configured objects, and hosts and sources seen in the data.
  const observed = entities.reduce((n, e) => n + (OBSERVED_TYPES.has(e.type) ? 1 : 0), 0);
  return (
    <p className="welcome-numbers">
      This catalog holds <strong>{(entities.length - observed).toLocaleString()}</strong> configured objects
      {observed > 0 && <> and <strong>{observed.toLocaleString()}</strong> hosts and sources seen in the data</>}
      {stacks > 1 && <>, from <strong>{stacks}</strong> stacks</>}
      {problems > 0 && <>; <Link to={searchPath({ health: ["critical", "warning"] })}><strong>{problems.toLocaleString()}</strong> have health problems</Link></>}.
    </p>
  );
}

/** Where to go for what, first steps, and the shortcuts. */
function GettingStarted({ builder }: { builder: boolean }) {
  return (
    <div className="welcome-more">
      <section aria-labelledby="welcome-areas">
        <h2 id="welcome-areas">Where to look</h2>
        <div className="welcome-areas">
          {MENUS.map((m) => {
            const area = AREA_QUESTIONS[m.id] ?? { title: m.label, question: "" };
            return (
              <div key={m.id} className="welcome-area">
                <h3>{area.title}</h3>
                {area.question && <p className="muted">{area.question}</p>}
                <ul>
                  {m.items.slice(0, AREA_LINKS).map((i) => (
                    <li key={i.to}><Link to={i.to}>{i.label}</Link> <span className="muted small">{i.hint}</span></li>
                  ))}
                </ul>
                {m.items.length > AREA_LINKS && <p className="small muted">And {m.items.length - AREA_LINKS} more in the <strong>{m.label}</strong> menu.</p>}
              </div>
            );
          })}
        </div>
      </section>

      <section aria-labelledby="welcome-steps">
        <h2 id="welcome-steps">First steps</h2>
        <ol className="welcome-steps">
          <li><strong>Find something you know.</strong> Type an index, sourcetype or search name in <strong>Search</strong> at the top, or <Link to="/search">browse</Link> and narrow with the filters.</li>
          <li><strong>Open it.</strong> Its page says what it is, who owns it and how healthy it is; <em>Lineage</em> and <em>Relationships</em> show what feeds it and what uses it.</li>
          <li><strong>See what needs attention.</strong> <Link to="/findings">Findings</Link> lists the problems by severity, worst first.</li>
          <li><strong>Add what Splunk does not know.</strong> Descriptions, owners, domains and tags come from your team&apos;s annotation files: an object&apos;s <em>Annotations</em> tab gives the lines to add, and the next build shows them everywhere.</li>
          {builder && <li><strong>Keep it current.</strong> On the <Link to="/build">Build</Link> page, schedule the build so the catalog follows Splunk.</li>}
        </ol>
      </section>

      <section aria-labelledby="welcome-keys">
        <h2 id="welcome-keys">Shortcuts</h2>
        <dl className="welcome-keys">
          <div><dt><kbd>/</kbd></dt><dd>Search</dd></div>
          <div><dt><kbd>Ctrl</kbd> <kbd>K</kbd></dt><dd>Go to any page or object by name <span className="nowrap">(<kbd>⌘</kbd> <kbd>K</kbd> on a Mac)</span></dd></div>
        </dl>
        <p className="muted small">Read-only: Delvecat never changes Splunk. More in <Link to="/help">Help</Link>.</p>
      </section>
    </div>
  );
}
