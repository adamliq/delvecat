import { lazy, type ComponentType } from "react";

/** A page loaded when first opened, so the first screen loads only what it needs. Once its
 * code is in, the page is rendered directly: lazy() would still suspend on its first render
 * (even with the code already loaded), and React then holds its "Loading" line for about
 * 300 ms. preload() starts the download early, before the page is rendered. */
export function page<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) {
  let Loaded: ComponentType | undefined;
  let loading: Promise<{ default: ComponentType }> | undefined;
  const preload = () => (loading ??= load().then(
    (m) => {
      Loaded = m[name];
      return { default: m[name] };
    },
    (err: unknown) => {
      // Forget a failed download (a dropped connection, or files replaced by an upgrade), so
      // opening the page again tries again: both this promise and lazy() would otherwise
      // keep the failure for as long as the window is open.
      loading = undefined;
      Lazy = lazy(preload);
      throw err;
    },
  ));
  let Lazy = lazy(preload);
  const Shown = () => (Loaded ? <Loaded /> : <Lazy />);
  return Object.assign(Shown, { preload });
}

/** Whether an error is a page's code failing to download, as each browser words it, rather
 * than a fault in the page itself. */
export function isChunkLoadError(error: unknown): boolean {
  const text = error instanceof Error ? `${error.name} ${error.message}` : String(error);
  return /dynamically imported module|Importing a module script failed|ChunkLoadError|Loading (CSS )?chunk|Unable to preload CSS/i.test(text);
}
