import { describe, expect, it } from "vitest";
import { kvStoreState, runSetupChecks } from "./setupChecks";

type Answer = { status: number; body?: unknown };

/** A splunkd that answers each path as given (404 for any other), and notes the requests. */
function splunkd(answers: Record<string, Answer>) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fetchFn = async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const path = url.replace(/^.*\/splunkd\/__raw/, "").replace(/\?.*$/, "");
    const a = answers[path] ?? { status: 404 };
    return new Response(JSON.stringify(a.body ?? {}), { status: a.status });
  };
  return { fetchFn, calls };
}

const READY = { entry: [{ content: { current: { status: "ready", disabled: false } } }] };

describe("the Build page's setup checks", () => {
  it("passes a stack that has everything", async () => {
    const { fetchFn, calls } = splunkd({
      "/services/authorization/roles/delvecat_user": { status: 200 },
      "/services/authorization/roles/delvecat_publisher": { status: 200 },
      "/services/kvstore/status": { status: 200, body: READY },
      "/services/delvecat/schedule": { status: 200, body: { loaded: true } },
      "/services/data/indexes/delvecat_exchange": { status: 200 },
    });
    const checks = await runSetupChecks("delvecat_exchange", fetchFn);
    expect(checks.map((c) => [c.id, c.state])).toEqual([["roles", "ok"], ["kvstore", "ok"], ["endpoints", "ok"], ["index", "ok"]]);
    // Read-only: the one POST is the schedule endpoint's probe, which writes nothing.
    const posts = calls.filter((c) => c.init?.method === "POST");
    expect(posts).toHaveLength(1);
    expect(JSON.parse(String(posts[0].init?.body))).toEqual({ probe: true });
  });

  it("says what is missing: a role, the KV store, a restart", async () => {
    const { fetchFn } = splunkd({
      "/services/authorization/roles/delvecat_user": { status: 200 },
      "/services/kvstore/status": { status: 200, body: { entry: [{ content: { current: { status: "unknown", disabled: true } } }] } },
    });
    const checks = Object.fromEntries((await runSetupChecks("delvecat_exchange", fetchFn)).map((c) => [c.id, c]));
    expect(checks.roles.state).toBe("problem");
    expect(checks.roles.detail).toContain("delvecat_publisher does not exist");
    expect(checks.kvstore.state).toBe("problem");
    expect(checks.kvstore.detail).toContain("Turned off");
    expect(checks.endpoints.state).toBe("problem");
    expect(checks.endpoints.detail).toContain("restart Splunk");
    // An index missing on a search head is often right (the indexers hold it): not flagged.
    expect(checks.index.state).toBe("unknown");
  });

  it("tells an endpoint that refuses you from one not loaded, and what it cannot read", async () => {
    const { fetchFn } = splunkd({
      "/services/authorization/roles/delvecat_user": { status: 403 },
      "/services/authorization/roles/delvecat_publisher": { status: 403 },
      "/services/kvstore/status": { status: 403 },
      "/services/delvecat/schedule": { status: 403, body: { error: "Only catalog publishers" } },
      "/services/data/indexes/x": { status: 403 },
    });
    const checks = Object.fromEntries((await runSetupChecks("x", fetchFn)).map((c) => [c.id, c]));
    expect(checks.roles.state).toBe("unknown");
    expect(checks.kvstore.state).toBe("unknown");
    expect(checks.endpoints.state).toBe("problem");
    expect(checks.endpoints.detail).toContain("refuse you");
    expect(checks.index.state).toBe("unknown");
  });

  it("reads the KV store's status as the build command does", () => {
    expect(kvStoreState(READY)).toBe("ready");
    expect(kvStoreState({ entry: [{ content: { current: { status: "starting" } } }] })).toBe("starting");
    expect(kvStoreState({ entry: [{ content: { current: { status: "ready", disabled: "1" } } }] })).toBe("disabled");
    expect(kvStoreState(null)).toBeNull();
  });
});
