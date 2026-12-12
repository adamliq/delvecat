import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { seriesOfDays } from "../lib/health";
import { HecSummary } from "./HecSummary";
import { UsagePanel } from "./UsagePanel";
import type { Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";

function panel(entity: Entity): string {
  const state = { status: "ready" as const, catalog: new Catalog(demoBundle()), search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><UsagePanel entity={entity} /></CatalogCtx.Provider>);
}

describe("HEC on an instance", () => {
  it("flags the queue once it is blocked in 1% of samples or more", () => {
    const html = renderToStaticMarkup(
      <HecSummary hec={{ enabled: true, port: 8088, queue: { maxSizeKb: 500, blockedSamples: 15, samples: 1440, window: "-24h" } }} />,
    );
    expect(html).toContain("queue blocked");
  });
  it("shows totals, acknowledgement, queue, settings and invalid-token senders", () => {
    const html = renderToStaticMarkup(
      <HecSummary hec={{
        enabled: true, port: 8088, invalidTokenRequests: 10, usageWindow: "-30d",
        totals: { events: 125, bytes: 5000, requests: 130, parserErrors: 5, authFailures: 5, ackQueries: 70, acked: 60, waitingAck: 0, servers: 1 },
        daily: [{ day: "2026-12-09", events: 50 }, { day: "2026-12-11", events: 75 }],
        queue: { maxSizeKb: 500, peakKb: 12, peakEvents: 3, blockedSamples: 2, samples: 1440, insertionFailures: 0, window: "-24h" },
        dedicatedIoThreads: 2, maxThreads: 0, maxSockets: 0, ackIdleCleanup: true, maxEventSize: "8MiB", backpressure: "disabled",
        invalidTokenSenders: [{ ip: "127.0.0.1", count: 10 }],
      }} />,
    );
    expect(html).toContain("10 requests with an invalid token");
    // Blocked in 2 of 1,440 samples (0.14%): under the 1% the Blocked queues finding uses.
    expect(html).not.toContain("queue blocked");
    expect(html).toContain("125 events, 5 KB in 130 requests in the last 30 days");
    expect(html).toContain("5 with errors; 5 failed authentication");
    expect(html).toContain("0 requests waited for acknowledgement, 60 acknowledged; 70 ack status queries");
    expect(html).toContain("500 KB, peak 12 KB / 3 events; blocked in 2 of 1,440 samples");
    expect(html).toContain("2 I/O threads, max threads auto");
    expect(html).toContain("max JSON event 8MiB, back-pressure disabled");
    expect(html).toContain("127.0.0.1 (10)");
    expect(html).toContain("HEC events per day");
  });

  it("is a single line when only on/off is known", () => {
    const html = renderToStaticMarkup(<HecSummary hec={{ enabled: false }} />);
    expect(html).toContain("off");
    expect(html).not.toContain("HEC traffic");
  });

  it("fills missing days with zero", () => {
    expect(seriesOfDays([{ day: "2026-12-11", events: 7 }, { day: "2026-12-09", events: 2 }, { day: "x" }], "events"))
      .toEqual({ start: "2026-12-09", counts: [2, 0, 7] });
    expect(seriesOfDays(undefined, "events")).toBeNull();
  });
});

describe("HEC on a token", () => {
  it("shows requests, acknowledgement, problems, a daily chart and rejected senders", () => {
    const html = panel({
      id: "a:input:x/http://t", type: "input", name: "http://t",
      usage: {
        hecEvents: 60, hecBytes: 3000, hecBytesIndexed: 2900000, hecRequests: 60, hecErrors: 5, hecRequestsToDisabled: 0,
        hecOversizedEvents: 1, hecAckQueries: 70, hecAcked: 60, hecWaitingAck: 0, hecWindow: "-30d",
        hecDaily: [{ day: "2026-12-10", events: 20 }, { day: "2026-12-11", events: 40 }],
        hecRejections: [{ reason: "Incorrect index", index: "nope", count: 5 }],
        hecRejectedSenders: [{ ip: "10.0.0.5", count: 5 }],
      },
    } as unknown as Entity);
    expect(html).toContain("HEC events a day");
    expect(html).toContain("0 requests waited for acknowledgement, 60 acknowledged; 70 ack status queries");
    expect(html).toContain("2.9 MB");
    expect(html).toContain("5 with errors; 1 oversized events");
    expect(html).toContain("10.0.0.5 (5)");
  });
});
