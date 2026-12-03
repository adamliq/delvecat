import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";

// Whether the page is being printed. One listener for the whole page: when printing starts,
// every table and panel that grows for print does so in one synchronous render (a listener
// each, with its own render, took minutes on a page with thousands of panels), and they all
// go back to how they were afterwards.
let printing = false;
const listeners = new Set<() => void>();
let installed = false;

function set(value: boolean) {
  if (printing === value) return;
  printing = value;
  for (const l of listeners) l();
}

function install() {
  if (installed || typeof window === "undefined") return;
  installed = true;
  window.addEventListener("beforeprint", () => flushSync(() => set(true)));
  window.addEventListener("afterprint", () => set(false));
}

function subscribe(l: () => void) {
  install();
  listeners.add(l);
  return () => listeners.delete(l);
}

export const isPrinting = () => printing;

export function usePrinting(): boolean {
  return useSyncExternalStore(subscribe, isPrinting, () => false);
}
