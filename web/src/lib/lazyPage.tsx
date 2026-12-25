import { lazy, type ComponentType } from "react";

/** A page loaded when first opened, so the first screen loads only what it needs. Once its
 * code is in, the page is rendered directly: lazy() would still suspend on its first render
 * (even with the code already loaded), and React then holds its "Loading" line for about
 * 300 ms. preload() starts the download early, before the page is rendered. */
export function page<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) {
  let Loaded: ComponentType | undefined;
  let loading: Promise<{ default: ComponentType }> | undefined;
  const preload = () => (loading ??= load().then((m) => {
    Loaded = m[name];
    return { default: m[name] };
  }));
  const Lazy = lazy(preload);
  const Shown = () => (Loaded ? <Loaded /> : <Lazy />);
  return Object.assign(Shown, { preload });
}
