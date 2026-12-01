import { lazy, Suspense } from "react";
import { HashRouter, Link, Route, Routes, useLocation } from "react-router-dom";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Layout } from "./components/Layout";
import { useCatalogState } from "./lib/CatalogContext";
import { IN_SPLUNK } from "./lib/splunkSource";
import { BuildPage } from "./pages/BuildPage";
import { CoveragePage } from "./pages/CoveragePage";
import { DataProductPage } from "./pages/DataProductPage";
import { DomainsPage } from "./pages/DomainsPage";
import { EntityPage } from "./pages/EntityPage";
import { GlossaryPage } from "./pages/GlossaryPage";
import { GovernancePage } from "./pages/GovernancePage";
import { HealthPage } from "./pages/HealthPage";
import { CommandPage } from "./pages/CommandPage";
import { ChangesPage } from "./pages/ChangesPage";
import { TestingPage } from "./pages/TestingPage";
import { HelpPage } from "./pages/HelpPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { FindingsPage } from "./pages/FindingsPage";
import { ComparePage } from "./pages/ComparePage";
import { StacksPage } from "./pages/StacksPage";
import { DeploymentPage } from "./pages/DeploymentPage";
import { DataFlowPage } from "./pages/DataFlowPage";
import { DataSizePage } from "./pages/DataSizePage";
import { ObjectGraphPage } from "./pages/ObjectGraphPage";
import { InsightsPage } from "./pages/InsightsPage";
import { PropertiesPage } from "./pages/PropertiesPage";
import { Home } from "./pages/Home";
import { SchemasPage } from "./pages/SchemasPage";
import { SearchPage } from "./pages/SearchPage";

// SQLite (about 1 MB) loads only when the console is opened.
const SqlPage = lazy(() => import("./pages/SqlPage"));

function Body() {
  const { state } = useCatalogState();
  const { pathname } = useLocation();
  // In the Splunk app the Build page works with or without a catalog.
  if (IN_SPLUNK && pathname === "/build") return <BuildPage />;
  if (state.status === "loading") return <p className="muted" role="status">{state.stage ?? "Loading catalog…"}</p>;
  if (state.status === "error") {
    return (
      <div className="stack">
        <h1>No catalog loaded</h1>
        <p className="error">{state.message}</p>
        {IN_SPLUNK ? (
          <p>
            <Link to="/build">Build the catalog of this Splunk</Link> (needs the <code>delvecat_publisher</code>{" "}
            role), or publish one with <code>delvecat-ingest publish</code>.
          </p>
        ) : (
          <p>
            Use <strong>Open bundle</strong> to load a <code>catalog.json</code> produced by{" "}
            <code>delvecat-ingest</code>. The file is read in your browser and is not uploaded.
          </p>
        )}
      </div>
    );
  }
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/search" element={<SearchPage />} />
      <Route path="/entity/:id" element={<EntityPage />} />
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
      <Route path="/dataflow" element={<DataFlowPage />} />
      <Route path="/datasize" element={<DataSizePage />} />
      <Route path="/graph" element={<ObjectGraphPage />} />
      <Route path="/schemas" element={<SchemasPage />} />
      <Route path="/coverage" element={<CoveragePage />} />
      <Route path="/health" element={<HealthPage />} />
      <Route path="/findings" element={<FindingsPage />} />
      <Route path="/testing" element={<TestingPage />} />
      <Route path="/help" element={<HelpPage />} />
      <Route path="/governance" element={<GovernancePage />} />
      <Route path="/commands/:name" element={<CommandPage />} />
      <Route path="/changes" element={<ChangesPage />} />
      <Route path="/glossary/:term" element={<GlossaryPage />} />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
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
