import { Component, type ErrorInfo, type ReactNode } from "react";
import { isChunkLoadError } from "../lib/lazyPage";

/** What shows instead of a page that failed to render: what went wrong, and ways on. With
 * ``whole``, the whole app failed (nothing renders again without a reload). */
export function PageError({ error, whole = false }: { error: unknown; whole?: boolean }) {
  const message = error instanceof Error ? error.message : String(error);
  const reloadHome = () => { window.location.hash = "/"; window.location.reload(); };
  return (
    <div className="stack" role="alert">
      <h1>{whole ? "Licoryx Delvecat could not be shown" : "This page could not be shown"}</h1>
      {isChunkLoadError(error)
        // The browser's own text ("Failed to fetch dynamically imported module …") says
        // little; the likely causes and the cure are plain.
        ? <p>Its code could not be downloaded: the connection dropped, or Licoryx Delvecat was upgraded since this window opened. Reload to get the current version; opening the page again also tries again.</p>
        : <p>Something on it failed: <code>{message || "unknown error"}</code></p>}
      <p>
        {!whole && <><button type="button" className="btn" onClick={() => window.history.back()}>Go back</button>{" "}</>}
        <button type="button" className="btn" onClick={() => window.location.reload()}>Reload</button>{" "}
        {whole
          ? <button type="button" className="btn" onClick={reloadHome}>Open the home page</button>
          : <a className="btn" href="#/">Home</a>}
      </p>
    </div>
  );
}

type Props = { children: ReactNode; resetKeys?: unknown[]; whole?: boolean };
type State = { error: unknown; resetKeys: unknown[] };

/**
 * Keeps a render error from blanking the whole app: what is inside shows the error and
 * ways on instead, and is rendered again when one of ``resetKeys`` changes (another page,
 * another catalog).
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, resetKeys: [] };

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { error: error ?? new Error("unknown error") };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    const keys = props.resetKeys ?? [];
    const changed = keys.length !== state.resetKeys.length || keys.some((k, i) => k !== state.resetKeys[i]);
    return changed ? { error: null, resetKeys: keys } : null;
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error("Licoryx Delvecat could not show this page:", error, info.componentStack);
  }

  render() {
    return this.state.error ? <PageError error={this.state.error} whole={this.props.whole} /> : this.props.children;
  }
}
