import { Link, useLocation } from "react-router-dom";

/** An address with no page: say so, rather than showing the home page as if it were it. */
export function NotFoundPage() {
  const { pathname } = useLocation();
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
