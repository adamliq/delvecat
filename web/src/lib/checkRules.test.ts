import { describe, expect, it } from "vitest";
import { CHECK_RULES, thresholdLabel, thresholdValue } from "./checkRules";
import { CHECK_TITLES } from "./findings";
import { DEFAULT_THRESHOLDS, REMEDIES, sectionOf } from "./healthView";

describe("health check reference", () => {
  const ids = Object.keys(CHECK_TITLES);
  it("describes every check, in an area, with a remedy", () => {
    expect(Object.keys(CHECK_RULES).sort()).toEqual([...ids].sort());
    for (const id of ids) {
      const r = CHECK_RULES[id];
      expect(r.warning || r.critical, id).toBeTruthy();
      expect(r.needs, id).toBeTruthy();
      expect(r.appliesTo.length, id).toBeGreaterThan(0);
      expect(sectionOf(id), id).not.toBe("other");
      expect(REMEDIES[id], id).toBeDefined();
    }
  });
  it("names only thresholds a build reports, each with a label and a unit", () => {
    for (const [id, r] of Object.entries(CHECK_RULES)) {
      for (const k of r.thresholds) {
        expect(DEFAULT_THRESHOLDS[k], `${id}: ${k}`).toBeDefined();
        expect(thresholdLabel(k), k).not.toBe(k);
      }
    }
    expect(thresholdValue("staleCriticalHours", 168)).toBe("7 days");
    expect(thresholdValue("delayWarningSecs", 600)).toBe("10 minutes");
    expect(thresholdValue("skipWarningRatio", 0.1)).toBe("10%");
    expect(thresholdValue("volumeHighRatio", 3)).toBe("3× the usual");
    expect(thresholdValue("lookupLargeMB", 25)).toBe("25 MB");
    expect(thresholdValue("summaryCompleteWarning", 95)).toBe("95%");
    expect(thresholdValue("parsingMinEventsPerDay", 1000)).toBe("1,000 a day");
    expect(thresholdValue("windowOverlapFactor", 3)).toBe("3× the schedule interval");
    expect(thresholdValue("dispatchTtlLongSecs", 86400)).toBe("24 hours");
    expect(thresholdValue("queueBlockedWarningRatio", 0.05)).toBe("5%");
    expect(thresholdValue("forwarderSilentHours", 0.25)).toBe("15 minutes");
  });
  it("has no code names left in the text", () => {
    for (const [id, r] of Object.entries(CHECK_RULES)) {
      for (const t of [r.warning, r.critical, r.needs]) expect(t ?? "", id).not.toMatch(/\b[A-Z]{2,}_[A-Z_]+\b/);
    }
  });
});
