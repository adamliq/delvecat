/**
 * Every route of the web app (the <Route> elements in src/App.tsx), and the address the
 * browser tests open for each, on the demo catalog: smoke.cjs opens them all, so a page
 * added to the router is opened in Chromium in CI too. src/lib/smokeRoutes.test.ts fails
 * when this list and App.tsx disagree, or when a sample names an object the demo catalog
 * lacks.
 *
 * Keyed by the route's path as App.tsx writes it; the value is the address opened (with
 * a sample name for the parameterised ones). "*" (not found) is opened too.
 */
const enc = encodeURIComponent;

const ROUTES = {
  "/": "/",
  "/search": "/search?q=web",
  "/entity/*": `/entity/${enc("acme:index:web")}`,
  "/glossary": "/glossary",
  "/glossary/:term": `/glossary/${enc("Failed logon")}`,
  "/domains": "/domains",
  "/domains/:name": `/domains/${enc("Security")}`,
  "/products/:name": `/products/${enc("Order Data")}`,
  "/properties": "/properties",
  "/sql": "/sql",
  "/insights": "/insights",
  "/compare": "/compare",
  "/stacks": "/stacks",
  "/deployment": "/deployment",
  "/servers": "/servers",
  "/dataflow": "/dataflow",
  "/datasize": "/datasize",
  "/scheduler": "/scheduler",
  "/acceleration": "/acceleration",
  "/graph": "/graph",
  "/dependencies": "/dependencies",
  "/schemas": "/schemas",
  "/coverage": "/coverage",
  "/microsoft-coverage": "/microsoft-coverage",
  "/health": "/health",
  "/findings": "/findings",
  "/test-library": "/test-library",
  "/build-parts": "/build-parts",
  // Moved to /test-library: opening it must land there.
  "/checks": "/checks",
  "/testing": "/testing",
  "/help": "/help",
  "/welcome": "/welcome",
  "/governance": "/governance",
  "/rest-exposure": "/rest-exposure",
  "/commands/:name": `/commands/${enc("stats")}`,
  "/changes": "/changes",
  "*": "/no-such-page",
};

module.exports = { ROUTES };
