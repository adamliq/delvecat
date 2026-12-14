import { describe, expect, it } from "vitest";
import type { Instance } from "../generated/catalog";
import {
  ALL_PARTS,
  buildInstance,
  buildJobState,
  cancelBuild,
  heldBy,
  lastBuild,
  buildSearch,
  DEFAULT_PARTS,
  formKey,
  delvecatIdentity,
  isHostName,
  isImportIndex,
  lastBuildOptions,
  settleRunning,
  STALE_BUILD_MS,
  startingOptions,
  type BuildStatus,
  invalidHosts,
} from "./splunkBuild";

const base = { parts: ["apps"], searchTimeout: 300, redact: "none" as const, instance: "", instanceName: "" };

describe("the build search takes only values a build accepts", () => {
  it("writes redaction as none or internal, whatever the status document held", () => {
    // The Build page fills redact from the shared build status, which publishers can write.
    const crafted = buildSearch({ ...base, redact: "none | delete" as never });
    expect(crafted).toContain(" redact=none");
    expect(crafted).not.toContain("delete");
    expect(buildSearch({ ...base, redact: "internal" })).toContain(" redact=internal");
  });

  it("refreshes from an index only with a name of 1 to 80 characters", () => {
    const longest = `a${"b".repeat(79)}`;
    expect(isImportIndex(longest)).toBe(true);
    expect(isImportIndex(`${longest}c`)).toBe(false);
    expect(isImportIndex("-x")).toBe(false);
    expect(buildSearch({ ...base, importIndex: longest })).toContain(` importindex=${longest}`);
    expect(buildSearch({ ...base, importIndex: `${longest}c` })).not.toContain("importindex");
  });

  it("adds new stacks only from valid host names, and only with an index", () => {
    const withIndex = { ...base, importIndex: "delvecat_exchange" };
    expect(buildSearch({ ...withIndex, importHosts: " es-sh01, idx.example.com,es-sh01 " }))
      .toContain(' importindex=delvecat_exchange importnew=true importhosts="es-sh01,idx.example.com"');
    expect(buildSearch({ ...base, importHosts: "es-sh01" })).not.toContain("importhosts");
    expect(buildSearch({ ...withIndex, importHosts: "es-sh01, x | delete" })).not.toContain("importhosts");
    expect(buildSearch({ ...withIndex, importHosts: " , " })).not.toContain("importhosts");
    // New stacks from any host: no host list.
    expect(buildSearch({ ...withIndex, importNew: true })).toMatch(/ importindex=delvecat_exchange importnew=true$/);
    expect(buildSearch({ ...withIndex, importNew: true, importHosts: "a, b" })).toContain(' importnew=true importhosts="a,b"');
    expect(buildSearch({ ...withIndex, importNew: false, importHosts: "a" })).not.toMatch(/importnew|importhosts/);
    expect(buildSearch({ ...base, importNew: true })).not.toContain("importnew");
    expect(invalidHosts("ok, bad host,\"q\"")).toEqual(["bad host", '"q"']);
    const last = (options: Record<string, unknown>) => lastBuildOptions({ options } as unknown as BuildStatus);
    expect(last({ importHosts: ["es-sh01", "x | y", 3, "idx"] })).toEqual({ importHosts: "es-sh01, idx" });
    expect(last({ importHosts: "es-sh01" })).toEqual({});
    expect(last({ importNew: true, importHosts: null })).toEqual({ importNew: true });
    expect(last({ importNew: "yes" })).toEqual({});
  });
});

describe("Splunk Web's CSRF cookie", () => {
  const cookie = "splunkweb_csrf_token_8000=first; x=1; splunkweb_csrf_token_8443=second%3D";
  it("takes the one for this page's port when two Splunk Webs share the host", () => {
    expect(formKey(cookie, "8443")).toBe("second=");
    expect(formKey(cookie, "8000")).toBe("first");
  });
  it("falls back to the only one (a proxy in front, on another port)", () => {
    expect(formKey("splunkweb_csrf_token_8000=only", "443")).toBe("only");
    expect(formKey("a=1", "8000")).toBeNull();
  });
});

describe("the Build page starts from the last build", () => {
  const status = (options: Record<string, unknown>, more: Partial<BuildStatus> = {}): BuildStatus =>
    ({ state: "done", sid: "s1", user: "admin", startedAt: "", updatedAt: "", step: "done", options, ...more }) as BuildStatus;

  it("takes its parts, time limit, field indexes, redaction and import index", () => {
    expect(lastBuildOptions(status({
      parts: ["apps", "fields", "inventory"], searchTimeout: 120, fieldIndexes: "web, app_*", redact: "internal", importIndex: "delvecat_exchange",
    }))).toEqual({ parts: ["apps", "fields", "inventory"], searchTimeout: 120, fieldIndexes: "web, app_*", redact: "internal", importIndex: "delvecat_exchange" });
  });

  it("leaves out what a build would not take, without failing on the wrong types", () => {
    expect(lastBuildOptions(status({ parts: "apps", searchTimeout: "300 | x", fieldIndexes: ["web"], redact: "x | delete", importIndex: "a b" })))
      .toEqual({ redact: "none" });
    expect(lastBuildOptions(status({ parts: ["gone"], redact: null, importIndex: null, fieldIndexes: null }))).toEqual({});
    expect(lastBuildOptions(null)).toEqual({});
  });

  it("ticks parts added since that build: those it did not offer, or split from one it ran", () => {
    const now = lastBuildOptions(status({ parts: ["apps", "enterpriseSecurity"], offered: ["apps", "enterpriseSecurity", "fields"] })).parts!;
    expect(now).toContain("soar");
    expect(now).toContain("indexes"); // not offered then
    expect(now).not.toContain("fields"); // slow: never ticked for you
    expect(now).not.toContain("rsyslog"); // reads local files: never ticked for you
    // Offered and left out: stays out.
    const kept = lastBuildOptions(status({ parts: ["apps", "enterpriseSecurity"], offered: ALL_PARTS })).parts!;
    expect(kept).toEqual(["apps", "enterpriseSecurity"]);
    // A build before parts were recorded: SOAR and Exposure Analytics follow Enterprise Security.
    expect(lastBuildOptions(status({ parts: ["apps", "enterpriseSecurity"] })).parts).toEqual(["apps", "enterpriseSecurity", "soar", "exposureAnalytics"]);
    expect(lastBuildOptions(status({ parts: ["apps"] })).parts).toEqual(["apps"]);
  });

  it("reads a build of every part with field discovery (no parts named)", () => {
    // The default parts and field discovery, in the Build page's order: a build that names no
    // parts never reads rsyslog files.
    const parts = lastBuildOptions(status({ parts: null, fields: true })).parts!;
    expect(parts).toEqual(ALL_PARTS.filter((id) => [...DEFAULT_PARTS, "fields"].includes(id)));
    expect(parts).toContain("fields");
    expect(parts).not.toContain("rsyslog");
    expect(parts).toHaveLength(DEFAULT_PARTS.length + 1);
    expect(lastBuildOptions(status({ parts: null, fields: false })).parts).toBeUndefined();
    expect(DEFAULT_PARTS).not.toContain("fields");
  });

  it("takes the rsyslog files the last build read, when the app may read them", () => {
    expect(lastBuildOptions(status({ parts: ["inputs", "rsyslog"], rsyslogPaths: "/etc/rsyslog.conf, /etc/rsyslog.d/*.conf" })))
      .toEqual({ parts: ["inputs", "rsyslog"], rsyslogPaths: "/etc/rsyslog.conf, /etc/rsyslog.d/*.conf" });
    // Never a file the app may not read, nor anything but text.
    expect(lastBuildOptions(status({ rsyslogPaths: "/etc/shadow" }))).toEqual({});
    expect(lastBuildOptions(status({ rsyslogPaths: ["/etc/rsyslog.conf"] }))).toEqual({});
    expect(lastBuildOptions(status({ rsyslogPaths: null }))).toEqual({});
    // A build that ran rsyslog with every part named keeps it; one that offered it and left it out does not get it.
    expect(lastBuildOptions(status({ parts: ALL_PARTS, offered: ALL_PARTS })).parts).toContain("rsyslog");
    expect(lastBuildOptions(status({ parts: DEFAULT_PARTS, offered: ALL_PARTS })).parts).not.toContain("rsyslog");
    // An older build that did not offer it: still not ticked.
    expect(lastBuildOptions(status({ parts: DEFAULT_PARTS.filter((id) => id !== "apps"), offered: ["apps"] })).parts).not.toContain("rsyslog");
  });

  const own: Instance = { id: "acme", name: "Acme search head", kind: "splunkEnterprise" };
  const east: Instance = { id: "east", name: "East", kind: "splunkEnterprise", imported: { from: "index delvecat_exchange" } };

  it("builds this Splunk's own instance, never a stack imported from elsewhere", () => {
    // A build that kept an imported stack lists it first.
    expect(buildInstance([east, own], null)).toEqual({ instance: "acme", instanceName: "Acme search head" });
    expect(buildInstance([east], null)).toEqual({ instance: "", instanceName: "" });
  });

  it("takes the id and the name from the same instance, the last build's first", () => {
    expect(buildInstance([east, own], status({}, { instance: "acme" }))).toEqual({ instance: "acme", instanceName: "Acme search head" });
    expect(buildInstance([east, own], status({}, { instance: "east" }))).toEqual({ instance: "east", instanceName: "" });
    expect(buildInstance([], status({}, { instance: "acme" }))).toEqual({ instance: "acme", instanceName: "" });
    expect(buildInstance([{ ...own, name: "acme" }], null)).toEqual({ instance: "acme", instanceName: "" });
  });
});

describe("following a build's search", () => {
  const answer = (status: number, body: unknown = {}) => async () => new Response(JSON.stringify(body), { status });
  const job = (content: Record<string, unknown>) => ({ entry: [{ content }] });

  it("takes only 404 for a search that is gone; another account's (403) or an error is still running", async () => {
    expect(await buildJobState("s", answer(404))).toBeNull();
    expect(await buildJobState("s", answer(403))).toBe("hidden");
    expect(await buildJobState("s", answer(503))).toBe("hidden");
    expect(await buildJobState("s", async () => { throw new TypeError("Failed to fetch"); })).toBe("hidden");
    expect(await buildJobState("s", answer(200, job({ dispatchState: "RUNNING", isDone: false, isFailed: false })))).toMatchObject({ isDone: false });
  });

  const running: BuildStatus = { state: "running", sid: "s1", user: "jlee", startedAt: "2026-11-29T10:00:00Z", updatedAt: "2026-11-29T10:05:00Z", step: "reading apps" };
  const at = (iso: string) => Date.parse(iso);

  it("keeps a running build it cannot see as running", () => {
    expect(settleRunning(running, "hidden", at("2026-11-29T10:06:00Z"))).toBe(running);
    expect(settleRunning(running, { dispatchState: "RUNNING", isDone: false, isFailed: false, messages: [] }, at("2026-11-29T10:06:00Z"))).toBe(running);
  });

  it("shows it failed when its search is gone or ended, or it stopped reporting as long as a new build may start", () => {
    expect(settleRunning(running, null)).toMatchObject({ state: "failed", message: "The build's search ended before it finished (cancelled?)." });
    expect(settleRunning(running, { dispatchState: "FAILED", isDone: true, isFailed: true, messages: ["boom"] })).toMatchObject({ state: "failed", message: "boom" });
    const stale = settleRunning(running, "hidden", at("2026-11-29T10:05:00Z") + STALE_BUILD_MS + 1000);
    expect(stale.state).toBe("failed");
    expect(running.state).toBe("running"); // not changed in place
  });
});

describe("cancelling a build", () => {
  const answer = (status: number, body: unknown = {}) => async () => new Response(JSON.stringify(body), { status });

  it("says when Splunk refuses, and takes a search already gone as cancelled", async () => {
    await expect(cancelBuild("s", answer(200))).resolves.toBeUndefined();
    await expect(cancelBuild("s", answer(404))).resolves.toBeUndefined();
    await expect(cancelBuild("s", answer(403))).rejects.toThrow("Only the user who started this build, or an admin, can cancel");
    await expect(cancelBuild("s", answer(500, { messages: [{ text: "boom" }] }))).rejects.toThrow("boom");
  });
});

describe("an import or a publish holding the build status", () => {
  const last: BuildStatus = { state: "done", sid: "b1", user: "admin", startedAt: "2026-11-29T10:00:00Z", updatedAt: "2026-11-29T10:05:00Z", step: "done" };
  const importing: BuildStatus = {
    state: "importing", sid: "importing-1", user: "alice", step: "publishing the imported catalog",
    startedAt: "2026-11-29T11:00:00Z", updatedAt: "2026-11-29T11:01:00Z", last,
  };

  it("names what holds it, and shows the last build under it", () => {
    const now = Date.parse("2026-11-29T11:02:00Z");
    expect(heldBy(importing, now)).toBe(importing);
    expect(lastBuild(importing)).toBe(last);
    expect(heldBy(last, now)).toBeNull();
    expect(lastBuild(last)).toBe(last);
    expect(lastBuild({ ...importing, last: undefined })).toBeNull();
  });

  it("starts the Build page's form from the build it replaced, not from the claim", () => {
    const built: BuildStatus = { ...last, instance: "acme", options: { parts: ["apps", "users"], redact: "internal", searchTimeout: 60 } };
    const own: Instance = { id: "acme", name: "Acme search head", kind: "splunkEnterprise" };
    const expected = { parts: ["apps", "users"], redact: "internal", searchTimeout: 60, instance: "acme", instanceName: "Acme search head" };
    expect(startingOptions([own], { ...importing, last: built })).toEqual(expected);
    expect(startingOptions([own], { ...importing, state: "publishing", last: built })).toEqual(expected);
    expect(startingOptions([own], built)).toEqual(expected);
    expect(startingOptions([own], null)).toEqual({ instance: "acme", instanceName: "Acme search head" });
  });

  it("takes one with no news for 15 minutes for dead, as builds do", () => {
    expect(heldBy(importing, Date.parse("2026-11-29T11:17:00Z"))).toBeNull();
    expect(heldBy({ ...importing, state: "publishing" }, Date.parse("2026-11-29T11:10:00Z"))?.state).toBe("publishing");
  });
});

describe("this Delvecat's role and host name", () => {
  const base = { parts: ["apps"], searchTimeout: 120, redact: "none" as const, instance: "sh", instanceName: "" };
  it("passes them to the build, and leaves out a host name that is not valid", () => {
    expect(buildSearch({ ...base, delvecatRole: "master", hostName: "splunk-sh01.example.com" })).toContain('role=master hostname="splunk-sh01.example.com"');
    expect(buildSearch({ ...base, delvecatRole: "slave" })).toContain("role=slave");
    const none = buildSearch({ ...base, delvecatRole: "", hostName: "bad host; | delete" });
    expect(none).not.toContain("role=");
    expect(none).not.toContain("hostname=");
    expect(isHostName("sh01")).toBe(true);
    expect(isHostName("-x")).toBe(false);
  });
  it("starts the form from the last build, then from the catalog", () => {
    expect(lastBuildOptions({ state: "done", options: { role: "slave", hostName: "h1" } } as never)).toMatchObject({ delvecatRole: "slave", hostName: "h1" });
    expect(lastBuildOptions({ state: "done", options: { role: "boss", hostName: "a b" } } as never)).not.toHaveProperty("delvecatRole");
  });
  it("shows the catalog's own instance, never an imported one", () => {
    const own = { id: "sh", name: "sh", kind: "splunkEnterprise", properties: { delvecatRole: "master", delvecatHostName: "sh01" } };
    const imported = { id: "emea", name: "EMEA", kind: "splunkEnterprise", imported: { from: "x" }, properties: { delvecatRole: "slave", delvecatHostName: "emea01" } };
    expect(delvecatIdentity([imported, own] as never)).toEqual({ role: "master", hostName: "sh01" });
    expect(delvecatIdentity([imported] as never)).toBeUndefined();
  });
});
