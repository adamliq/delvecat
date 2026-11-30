import type { KeyboardEvent } from "react";

/**
 * Arrow keys, Home and End for a row of tabs (role="tablist"): move to the next tab, select
 * it and give it focus. With this, only the selected tab is a Tab stop (tabIndex 0, the
 * others -1), as for tabs elsewhere.
 */
export function onTabKeys(e: KeyboardEvent<HTMLElement>) {
  const tabs = [...e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')];
  const at = tabs.indexOf(document.activeElement as HTMLElement);
  if (at < 0) return;
  const next =
    e.key === "ArrowRight" ? (at + 1) % tabs.length
    : e.key === "ArrowLeft" ? (at - 1 + tabs.length) % tabs.length
    : e.key === "Home" ? 0
    : e.key === "End" ? tabs.length - 1
    : -1;
  if (next < 0) return;
  e.preventDefault();
  tabs[next].click();
  tabs[next].focus();
}
