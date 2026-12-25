import { lazy, Suspense } from "react";
import { HashRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { CatalogLoader } from "./components/CatalogLoader";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Layout } from "./components/Layout";
import { useCatalogState } from "./lib/CatalogContext";
import { loadAttack } from "./lib/coverage";
import { page } from "./lib/lazyPage";
import { IN_SPLUNK } from "./lib/splunkSource";
import { EntityPage } from "./pages/EntityPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { Home } from "./pages/Home";
import { SearchPage } from "./pages/SearchPage";
import { WelcomePage } from "./pages/WelcomePage";

// SQLite (about 1 MB) loads only when the console is opened.
const SqlPage = lazy(() => import("./pages/SqlPage"));
const BuildPage = page(() => import("./pages/BuildPage"), "BuildPage");
const CoveragePage = page(() => import("./pages/CoveragePage"), "CoveragePage");
const MicrosoftCoveragePage = page(() => import("./pages/MicrosoftCoveragePage"), "MicrosoftCoveragePage");
const DataProductPage = page(() => import("./pages/DataProductPage"), "DataProductPage");
const DomainsPage = page(() => import("./pages/DomainsPage"), "DomainsPage");
const GlossaryPage = page(() => import("./pages/GlossaryPage"), "GlossaryPage");
const GovernancePage = page(() => import("./pages/GovernancePage"), "GovernancePage");
const RestExposurePage = page(() => import("./pages/RestExposurePage"), "RestExposurePage");
const HealthPage = page(() => import("./pages/HealthPage"), "HealthPage");
const CommandPage = page(() => import("./pages/CommandPage"), "CommandPage");
const ChangesPage = page(() => import("./pages/ChangesPage"), "ChangesPage");
const TestingPage = page(() => import("./pages/TestingPage"), "TestingPage");
const HelpPage = page(() => import("./pages/HelpPage"), "HelpPage");
const FindingsPage = page(() => import("./pages/FindingsPage"), "FindingsPage");
const BuildPartsPage = page(() => import("./pages/BuildPartsPage"), "BuildPartsPage");
const ChecksPage = page(() => import("./pages/ChecksPage"), "ChecksPage");
const ComparePage = page(() => import("./pages/ComparePage"), "ComparePage");
const StacksPage = page(() => import("./pages/StacksPage"), "StacksPage");
const DeploymentPage = page(() => import("./pages/DeploymentPage"), "DeploymentPage");
const ServersPage = page(() => import("./pages/ServersPage"), "ServersPage");
const DataFlowPage = page(() => import("./pages/DataFlowPage"), "DataFlowPage");
const DataSizePage = page(() => import("./pages/DataSizePage"), "DataSizePage");
const ObjectGraphPage = page(() => import("./pages/ObjectGraphPage"), "ObjectGraphPage");
const DependenciesPage = page(() => import("./pages/DependenciesPage"), "DependenciesPage");
const InsightsPage = page(() => import("./pages/InsightsPage"), "InsightsPage");
const PropertiesPage = page(() => import("./pages/PropertiesPage"), "PropertiesPage");
const SchemasPage = page(() => import("./pages/SchemasPage"), "SchemasPage");
const AccelerationPage = page(() => import("./pages/AccelerationPage"), "AccelerationPage");
const SchedulerPage = page(() => import("./pages/SchedulerPage"), "SchedulerPage");

/** The lazily loaded page of each route, by the path's first part. */
const PAGE_OF: Record<string, { preload: () => Promise<unknown> }> = {
  "/build": BuildPage, "/coverage": CoveragePage, "/microsoft-coverage": MicrosoftCoveragePage,
  "/products": DataProductPage, "/domains": DomainsPage, "/glossary": GlossaryPage,
  "/governance": GovernancePage, "/rest-exposure": RestExposurePage, "/health": HealthPage,
  "/commands": CommandPage, "/changes": ChangesPage, "/testing": TestingPage, "/help": HelpPage,
  "/findings": FindingsPage, "/build-parts": BuildPartsPage, "/test-library": ChecksPage,
  "/checks": ChecksPage, "/compare": ComparePage, "/stacks": StacksPage,
  "/deployment": DeploymentPage, "/servers": ServersPage, "/dataflow": DataFlowPage,
  "/datasize": DataSizePage, "/graph": ObjectGraphPage, "/dependencies": DependenciesPage,
  "/insights": InsightsPage, "/properties": PropertiesPage, "/schemas": SchemasPage,
  "/acceleration": AccelerationPage, "/scheduler": SchedulerPage,
};

/** Start downloading the page a URL opens (and, for Coverage, its ATT&CK data) while the
 * catalog loads: otherwise the page's code is asked for only once the catalog is ready. */
function preloadFor(hash: string) {
  const path = hash.replace(/^#/, "").split(/[?#]/)[0];
  const first = `/${path.split("/")[1] ?? ""}`;
  PAGE_OF[first]?.preload().catch(() => {}); // a failed load shows on the page itself
  if (first === "/coverage") loadAttack().catch(() => {});
}
if (typeof window !== "undefined") preloadFor(window.location.hash);

function Body() {
  const { state } = useCatalogState();
  const { pathname } = useLocation();
  // In the Splunk app the Build page works with or without a catalog.
  if (IN_SPLUNK && pathname === "/build") return <Suspense fallback={<p className="muted" role="status">Loading the page…</p>}><BuildPage /></Suspense>;
  if (state.status === "loading") return <CatalogLoader stage={state.stage ?? "Loading catalog…"} />;
  if (state.status === "error") {
    return <WelcomePage problem={state.message} />;
  }
  return (
    <Suspense fallback={<p className="muted" role="status">Loading the page…</p>}>
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/search" element={<SearchPage />} />
      {/* A splat, so an id typed or pasted with a raw "/" in it (app/name ids) opens too. */}
      <Route path="/entity/*" element={<EntityPage />} />
      <Route path="/glossary" element={<GlossaryPage />} />
      <Route path="/domains" element={<DomainsPage />} />
      <Route path="/domains/:name" element={<DomainsPage />} />
      <Route path="/products/:name" element={<DataProductPage />} />
      <Route path="/properties" element={<PropertiesPage />} />
      <Route path="/sql" element={<Suspense fallback={<p className="muted">Loading SQL console…</p>}><SqlPage /></Suspense>} />
      <Route path="/insights" element={<InsightsPage />} />
      <Route path="/compare" element={<ComparePage />} />
      <Route path="/stacks" element={<StacksPage />} />
      <Route path="/deployment" element={<DeploymentPage />} />
      <Route path="/servers" element={<ServersPage />} />
      <Route path="/dataflow" element={<DataFlowPage />} />
      <Route path="/datasize" element={<DataSizePage />} />
      <Route path="/scheduler" element={<SchedulerPage />} />
      <Route path="/acceleration" element={<AccelerationPage />} />
      <Route path="/graph" element={<ObjectGraphPage />} />
      <Route path="/dependencies" element={<DependenciesPage />} />
      <Route path="/schemas" element={<SchemasPage />} />
      <Route path="/coverage" element={<CoveragePage />} />
      <Route path="/microsoft-coverage" element={<MicrosoftCoveragePage />} />
      <Route path="/health" element={<HealthPage />} />
      <Route path="/findings" element={<FindingsPage />} />
      <Route path="/test-library" element={<ChecksPage />} />
      <Route path="/build-parts" element={<BuildPartsPage />} />
      <Route path="/checks" element={<ChecksMoved />} />
      <Route path="/testing" element={<TestingPage />} />
      <Route path="/help" element={<HelpPage />} />
      <Route path="/welcome" element={<WelcomePage />} />
      <Route path="/governance" element={<GovernancePage />} />
      <Route path="/rest-exposure" element={<RestExposurePage />} />
      <Route path="/commands/:name" element={<CommandPage />} />
      <Route path="/changes" element={<ChangesPage />} />
      <Route path="/glossary/:term" element={<GlossaryPage />} />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
    </Suspense>
  );
}

/** The checks page moved to /test-library (under Help): old links keep their filters. */
function ChecksMoved() {
  const { search } = useLocation();
  return <Navigate to={`/test-library${search}`} replace />;
}

/** The page: when it fails to render it says so, and the header stays usable to go elsewhere. */
function Page() {
  // The key is new for each navigation in the app; a URL typed in keeps it ("default").
  const { key, pathname, search } = useLocation();
  const { state } = useCatalogState();
  return (
    <ErrorBoundary resetKeys={[key, pathname, search, state]}>
      <Body />
    </ErrorBoundary>
  );
}

export function App() {
  return (
    <HashRouter>
      <Layout>
        <Page />
      </Layout>
    </HashRouter>
  );
}
