import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { CatalogProvider } from "./lib/CatalogContext";
import "./styles.css";

/** Splunk's page template fixes the viewport at 1160px wide, so phones would get the
 * desktop layout to pinch and pan. The app is responsive: let it use the device width. */
function setDeviceWidth() {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="viewport"]');
  if (meta && /width=\d/.test(meta.content)) meta.content = "width=device-width, initial-scale=1";
}

function mount() {
  setDeviceWidth();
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
