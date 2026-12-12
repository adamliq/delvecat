import { Link, useLocation } from "react-router-dom";

/** An address with no page: say so, rather than showing the home page as if it were it. */
export function NotFoundPage() {
  const { pathname } = useLocation();
  // The Build page runs only inside the Splunk app (it searches Splunk to make a catalog).
  if (pathname === "/build") {
    return (
      <div className="stack">
        <h1>Build</h1>
        <p>
          Building a catalog runs inside the Delvecat app in Splunk: open it there and choose Build. This copy is
          not running in Splunk, so it shows a catalog built elsewhere.
        </p>
        <p>
          Outside Splunk, build one from a command line with <code>delvecat-ingest</code>, or load a catalog file
          on the <Link to="/welcome">welcome page</Link>.
        </p>
        <p><Link to="/">Catalog overview</Link> · <Link to="/help">Help</Link></p>
      </div>
    );
  }
  return (
    <div className="stack">
      <h1>Page not found</h1>
      <p>There is no page at <code>{pathname}</code>. The link may be old, or mistyped.</p>
      <p>
        <Link to="/">Catalog overview</Link> · <Link to="/search">Browse the catalog</Link> · <Link to="/help">Help</Link>
      </p>
    </div>
  );
}
