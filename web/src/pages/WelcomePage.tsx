import { Link } from "react-router-dom";
import welcomeArt from "../assets/delvecat-welcome.webp";
import { useCatalogState } from "../lib/CatalogContext";
import { IN_SPLUNK } from "../lib/splunkSource";

/** The first page: what Delvecat is and how to start. Shown when no catalog is loaded,
 * and at /welcome at any time. `problem` is why no catalog could be shown. */
export function WelcomePage({ problem }: { problem?: string }) {
  const { state } = useCatalogState();
  const ready = state.status === "ready";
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
          <p className="welcome-actions">
            <Link className="btn btn-primary" to="/">Catalog overview</Link>
            <Link className="btn" to="/search">Browse the catalog</Link>
            <Link className="btn" to="/help">Help</Link>
          </p>
        ) : (
          <section aria-labelledby="welcome-start">
            <h2 id="welcome-start">No catalog loaded</h2>
            {problem && <p className="error" role="alert">{problem}</p>}
            {IN_SPLUNK ? (
              <>
                <p>To start, build the catalog of this Splunk. It needs the <code>delvecat_publisher</code> role.</p>
                <p className="welcome-actions">
                  <Link className="btn btn-primary" to="/build">Build the catalog</Link>
                </p>
                <p className="muted">
                  You can also publish one from a command line with <code>delvecat-ingest publish</code>. To only
                  read the catalog, you need the <code>delvecat_user</code> role.
                </p>
              </>
            ) : (
              <p>
                To start, use <strong>Load catalog</strong> at the top to open a <code>catalog.json</code> produced
                by <code>delvecat-ingest</code>. The file is read in your browser and is not uploaded.
              </p>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
