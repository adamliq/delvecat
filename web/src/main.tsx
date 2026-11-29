import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { CatalogProvider } from "./lib/CatalogContext";
import "./styles.css";

function mount() {
  // index.html has #root; Splunk's page template does not, so add one there.
  let root = document.getElementById("root");
  if (!root) {
    root = document.createElement("div");
    root.id = "root";
    document.body.appendChild(root);
  }
  createRoot(root).render(
    <StrictMode>
      {/* The last resort: pages have their own, below the header. */}
      <ErrorBoundary whole>
        <CatalogProvider>
          <App />
        </CatalogProvider>
      </ErrorBoundary>
    </StrictMode>,
  );
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
else mount();
