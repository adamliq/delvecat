import { describe, expect, it } from "vitest";
import { copyTime, offerState, staleBadge, type IndexOffer } from "./transfer";
import { senderState, type ImportSender } from "./importSchedule";
import { KEEP_ALIVE_DAYS, lastSentOf, masterWords, relayProblem, sendArgs, sendNowSearch, sendOptionsOf, sendSuffix, versionGap, versionWords } from "./sending";
import { sendOutcome, verifyWords } from "../components/LastSent";

const GEN = "x20261120T030000Z-0123456789ab";
const SHA = "a".repeat(64);

describe("sending options", () => {
  it("writes the arguments as the schedule endpoint does, and reads them back", () => {
    const send = { relay: "es, idx_2,es", force: true, keepAliveDays: 7 };
    expect(sendArgs(send)).toEqual(['relay="es,idx_2"', "force=true", "keepalive=7"]);
    expect(sendArgs({ keepAliveDays: KEEP_ALIVE_DAYS })).toEqual([]);
    const search = `| delvecatbuild redact=none${sendSuffix("hub_x", send)}`;
    expect(search).toBe('| delvecatbuild redact=none relay="es,idx_2" force=true keepalive=7 send=true | collect index=hub_x');
    expect(sendOptionsOf(search)).toEqual({ relay: "es,idx_2", force: true, keepAliveDays: 7 });
    expect(sendOptionsOf("| delvecatbuild send=true | collect index=x")).toEqual({});
  });

  it("refuses a relay list that is not instance ids", () => {
    expect(relayProblem("es, idx_2")).toBe("");
    expect(relayProblem('es, "x" | delete')).toMatch(/^Not instance ids/);
  });

  it("sends now with delvecatexport, relaying when asked", () => {
    expect(sendNowSearch("hub_x")).toBe("| delvecatexport | collect index=hub_x");
    expect(sendNowSearch("hub_x", "es,soc")).toBe('| delvecatexport relay="es,soc" | collect index=hub_x');
  });
});

describe("the last send", () => {
  it("is read field by field", () => {
    expect(lastSentOf({ generation: "bad", sentAt: "2026-11-20T03:00:00Z" })).toBeNull();
    const got = lastSentOf({ generation: GEN, sentAt: "2026-11-20T03:00:00Z", index: "a b", instances: ["es", "<x>"], parts: 3, bytes: -1, contentSha: SHA });
    expect(got).toMatchObject({ generation: GEN, instances: ["es"], parts: 3, contentSha: SHA });
    expect(got?.index).toBeUndefined();
    expect(got?.bytes).toBeUndefined();
  });

  it("says whether the copy is whole in the index", () => {
    const host = { host: "es-sh", parts: 4, received: 4, complete: true };
    expect(verifyWords({ index: "x", generation: GEN, found: true, complete: true, hosts: [host] })).toEqual({ text: "In index x, whole (4 of 4 parts, from host es-sh).", ok: true });
    expect(verifyWords({ index: "x", generation: GEN, found: true, complete: false, hosts: [{ ...host, received: 2, complete: false }] }).text).toContain("only 2 of 4 parts");
    expect(verifyWords({ index: "x", generation: GEN, found: false, complete: false, hosts: [] }).ok).toBe(false);
  });

  it("says what the master holds of it", () => {
    const last = lastSentOf({ generation: GEN, sentAt: "2026-11-20T03:00:00Z", instances: ["es"] });
    const sender = (s: Partial<ImportSender>) => ({ checked: true, senders: [{ stack: "ES", ids: ["es"], host: "es-sh", ...s } as ImportSender] });
    expect(masterWords({ checked: false }, last).ok).toBe(false);
    expect(masterWords({ checked: true, senders: [] }, last).text).toContain("did not see this stack");
    expect(masterWords(sender({ heldGeneration: GEN }), last).ok).toBe(true);
    expect(masterWords(sender({ heldGeneration: "x20261101T030000Z-0123456789ab", unchanged: true }), last).ok).toBe(true);
    expect(masterWords(sender({ heldGeneration: "x20261101T030000Z-0123456789ab" }), last).text).toContain("an earlier copy");
    expect(masterWords(sender({}), last).text).toContain("has not imported it");
  });
});

describe("versions", () => {
  it("says which version sent a copy, and how far apart", () => {
    expect(versionWords("0.150.0", "0.181.0")).toBe("sent by Licoryx Delvecat 0.150.0 (this is 0.181.0)");
    expect(versionWords("0.181.0", "0.181.0")).toBe("sent by Licoryx Delvecat 0.181.0");
    expect(versionWords(undefined, "0.181.0")).toBe("");
    expect(versionGap("0.150.0", "0.181.0")).toBe(31);
    expect(versionGap("1.0.0", "0.181.0")).toBe(1000);
    expect(versionGap("dev", "0.181.0")).toBeUndefined();
  });
});

describe("the main stack", () => {
  const offer = (o: Partial<IndexOffer>): IndexOffer => ({ generation: "x20261123T030000Z-0123456789ab", host: "es-sh", instances: [{ id: "es", name: "ES" }], sentAt: "2026-11-23T03:00:00Z", parts: 1, received: 1, complete: true, importable: true, ...o });
  const bundle = { instances: [{ id: "es", name: "ES", imported: { at: "2026-11-20T04:00:00Z", generation: GEN, host: "es-sh", sentAt: "2026-11-20T03:00:00Z", contentSha: SHA } }] } as never;

  it("tells a copy sent again unchanged from a newer one", () => {
    expect(offerState(offer({ contentSha: SHA }), bundle)).toBe("unchanged");
    expect(offerState(offer({ contentSha: "b".repeat(64) }), bundle)).toBe("newer");
    expect(offerState(offer({ contentSha: SHA, host: "other" }), bundle)).toBe("newer");
  });

  it("judges an imported stack's age by when its catalog was made", () => {
    const now = Date.parse("2026-11-30T00:00:00Z");
    expect(copyTime({ at: "2026-11-20T04:00:00Z", sentAt: "2026-11-20T03:00:00Z", confirmedAt: "2026-11-28T03:00:00Z" })).toBe("2026-11-28T03:00:00Z");
    expect(staleBadge({ sentAt: "2026-11-20T03:00:00Z", confirmedAt: "2026-11-28T03:00:00Z" }, 7, undefined, now)).toBeNull();
    const relayed = { sentAt: "2026-11-29T03:00:00Z", origin: { sentAt: "2026-11-01T03:00:00Z", via: "hub" } };
    expect(copyTime(relayed)).toBe("2026-11-01T03:00:00Z");
    expect(staleBadge(relayed, 7, undefined, now)?.text).toBe("Made 28 days ago, relayed through hub");
  });

  it("does not wait for a copy it will not read again", () => {
    const now = Date.parse("2026-11-23T04:00:00Z");
    const s = { stack: "ES", ids: ["es"], host: "es-sh", heldGeneration: GEN, generation: "x20261123T030000Z-0123456789ab", sentAt: "2026-11-23T03:00:00Z" } as ImportSender;
    expect(senderState(s, now, 7).state).toBe("waiting");
    expect(senderState({ ...s, unchanged: true }, now, 7).state).toBe("current");
  });

  it("says a Send now failed, even when its job gives no message", () => {
    expect(sendOutcome(undefined, "s1")).toBe("running");
    expect(sendOutcome(null, "s1")).toBe("done");
    expect(sendOutcome({ isDone: false, isFailed: false, messages: [] }, "s1")).toBe("running");
    expect(sendOutcome({ isDone: true, isFailed: false, messages: [] }, "s1")).toBe("done");
    const failed = sendOutcome({ isDone: true, isFailed: true, messages: [] }, "s1");
    expect(typeof failed === "object" && failed.error).toContain("The send failed: see search s1");
    const said = sendOutcome({ isDone: true, isFailed: false, messages: ["index not found"] }, "s1");
    expect(typeof said === "object" && said.error).toMatch(/^index not found\. The copy may be noted/);
  });
});
