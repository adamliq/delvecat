import { useEffect, useState } from "react";
import { fmtBytes, heapNow, storageNow, type BrowserUsage } from "../lib/browserUsage";
import { Meter } from "./Meter";

const EVERY_MS = 5000;

/** Memory this tab's page uses (Chrome and Edge only) and what the app keeps in this
 * browser, read again every few seconds while shown. */
export function BrowserUsagePanel() {
  const [usage, setUsage] = useState<BrowserUsage>(() => ({ heap: heapNow() }));
  useEffect(() => {
    let live = true;
    const read = async () => {
      const storage = await storageNow();
      if (live) setUsage({ heap: heapNow(), storage });
    };
    void read();
    const t = setInterval(() => { if (!document.hidden) void read(); }, EVERY_MS);
    return () => { live = false; clearInterval(t); };
  }, []);
  const { heap, storage } = usage;
  return (
    <dl className="facts browser-usage">
      <div className="fact-pair">
        <dt>Memory used by this page</dt>
        <dd>
          {heap ? (
            <Meter value={heap.used} max={heap.limit} name="Memory used by this page" label={`${fmtBytes(heap.used)} of about ${fmtBytes(heap.limit)} allowed`} />
          ) : (
            <span className="muted">Not available in this browser (Chrome and Edge only)</span>
          )}
        </dd>
      </div>
      <div className="fact-pair">
        <dt>Stored in this browser</dt>
        <dd>
          {storage ? (
            <Meter value={storage.used} max={storage.quota} name="Stored in this browser" label={`${fmtBytes(storage.used)} of ${fmtBytes(storage.quota)} available`} />
          ) : (
            <span className="muted">Not available</span>
          )}
        </dd>
      </div>
    </dl>
  );
}

/** What the figures above do and do not count. */
export const BROWSER_USAGE_NOTE =
  "Memory is the page's JavaScript memory as the browser reports it: the SQL console (which runs on its own), " +
  "the page's drawing and the browser itself are not in it, so the browser's task manager shows more. " +
  "Stored is the catalog copy and SQL tables kept for later visits.";
