import { describe, expect, it } from "vitest";
import { compileRegex, regexBudget, regexExec, regexExecNth, regexTest } from "./linearRegex";

const posix = (p: string, i = false) => compileRegex(p, "posix", i)!;
const perl = (p: string) => compileRegex(p, "perl")!;

describe("linearRegex", () => {
  it("agrees with RegExp on ordinary patterns", () => {
    const cases: [string, string[]][] = [
      ["^a.c$", ["abc", "a-c", "abbc", "ac"]],
      ["x[0-9]+y", ["x12y", "xy", "zx9yz"]],
      ["(foo|bar)baz", ["barbaz", "foobaz", "fobaz"]],
      ["^(?:ab)*$", ["", "ab", "abab", "aba"]],
      ["\\bword\\b", ["a word.", "words", "sword"]],
      ["a{2,3}", ["a", "aa", "aaaa"]],
      ["[^/]+\\.log$", ["/var/x.log", "/var/.log", "/var/log"]],
      ["(?<![A-Za-z0-9_])(?=[A-Za-z0-9_])err", ["err", "an err", "xerr"]],
      ["(?<=[A-Za-z0-9_])(?![A-Za-z0-9_])", ["", "a", "a b"]],
      ["\\d+\\.\\d+", ["v1.2", "1.", ".2"]],
      ["[]a]", ["]", "a", "b"]],
    ];
    for (const [p, texts] of cases) {
      const rx = perl(p);
      expect(rx, p).not.toBeNull();
      // []a] means "] or a" in PCRE and Python; RegExp reads it otherwise.
      const js = new RegExp(p === "[]a]" ? "[\\]a]" : p);
      for (const t of texts) expect(regexTest(rx, t), `${p} on ${t}`).toBe(js.test(t));
    }
  });

  it("takes time linear in the text where RegExp backtracks", () => {
    const rx = posix("^([a-zA-Z0-9]+ ?)*$");
    const t0 = performance.now();
    expect(regexTest(rx, `${"a".repeat(5000)}!`)).toBe(false);
    expect(regexTest(posix("^(a+)+$"), `${"a".repeat(5000)}!`)).toBe(false);
    expect(regexTest(posix("^(a|a)*b"), "a".repeat(5000))).toBe(false);
    expect(performance.now() - t0).toBeLessThan(3000);
    // Past its budget it says it cannot tell rather than run on.
    expect(regexTest(compileRegex("(?:a?){500}a{500}", "posix")!, "a".repeat(2000), 10_000)).toBeUndefined();
  });

  it("finds the leftmost-longest match for POSIX and the leftmost-first for PCRE", () => {
    const p = "id=([0-9]+|[0-9]+-[0-9]+)";
    expect(regexExec(posix(p), "device id=12-34 up")!.groups[1]).toBe("12-34");
    expect(regexExec(perl(p), "device id=12-34 up")!.groups[1]).toBe("12");
    expect(regexExec(posix("a|ab|abc"), "xabcd")!.groups[0]).toBe("abc");
    expect(regexExec(posix("b+"), "abbbc")).toMatchObject({ index: 1, end: 4 });
    expect(regexExec(perl("(a+?)b"), "aaab")!.groups[1]).toBe("aaa");
    expect(regexExec(perl("x(y)?z"), "xz")!.groups).toEqual(["xz", undefined]);
  });

  it("matches a newline with . in POSIX patterns, not in PCRE ones", () => {
    expect(regexTest(posix("error.*timeout"), "error in session\nread timeout")).toBe(true);
    expect(regexTest(perl("error.*timeout"), "error in session\nread timeout")).toBe(false);
    expect(regexTest(posix("a$"), "a\n")).toBe(false);
    expect(regexTest(perl("a$"), "a\n")).toBe(true);
  });

  it("ignores case when asked, or with a leading (?i)", () => {
    expect(regexTest(posix("^fw[0-9]+$", true), "FW01")).toBe(true);
    expect(regexTest(posix("^[^a]$", true), "A")).toBe(false);
    expect(regexExec(perl("(?i)/DATA/([^/]+)/"), "/data/fw01/x")!.groups[1]).toBe("fw01");
  });

  it("takes named groups of either form, and refuses what it does not run", () => {
    expect(regexExec(perl("/(?<host>[^/]+)/"), "/fw01/x")!.groups[1]).toBe("fw01");
    expect(regexExec(perl("/(?P<host>[^/]+)/"), "/fw01/x")!.groups[1]).toBe("fw01");
    for (const p of ["(a)\\1", "a(?i)b", "(?<=a+)b", "[[:alpha:]]", "\\p{L}", "a*+", "(?>a)", "(", "a)", "[z-a]", "*a"]) {
      expect(compileRegex(p, "perl"), p).toBeNull();
    }
    expect(regexTest(perl("a{,2}"), "a{,2}")).toBe(true); // not a quantifier: the text itself
  });

  it("charges a search for the captures it copies, and refuses more than 200 groups", () => {
    expect(compileRegex(`${"()".repeat(2000)}x`, "posix")).toBeNull();
    const t0 = performance.now();
    // 150 groups: each step copies 302 slots; past the budget it cannot tell, and soon
    expect(regexExec(posix(`${"(a?)".repeat(150)}x`), "b".repeat(600))).toBeUndefined();
    expect(regexExec(posix(`${"()".repeat(200)}x`), "a".repeat(2000))).toBeUndefined();
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it("bounds the work of building a pattern, empty repeats too", () => {
    const t0 = performance.now();
    expect(compileRegex("^/x/([^/]+)/(?:(?:(?:){1000}){1000}){1000}", "perl")).toBeNull();
    expect(compileRegex("(?:(?:(?:){1000}){1000}){100}", "perl")).toBeNull();
    expect(compileRegex("(?i)(?:\\S{1000}){18}", "perl")).not.toBeNull();
    expect(compileRegex("(?i)(?:\\S{1000}){25}", "perl")).toBeNull();
    expect(performance.now() - t0).toBeLessThan(2000);
    expect(regexTest(perl("(?i)(?:\\S{3}){2}"), "AbCdEf")).toBe(true);
  });

  it("matches POSIX patterns on UTF-8 bytes, with ASCII case folding, as glibc in rsyslog's C locale", () => {
    // template2's FortigateDevname rule: [^-]{4} takes 4 bytes, and ü is two
    const devname = posix('^.{10,20}devname="[^\\x2d]{4}-[Ff][Ww][0-9][0-9]');
    expect(regexTest(devname, 'date=2026-12-14 devname="Bxr1-FW01" devid=FG100')).toBe(true);
    expect(regexTest(devname, 'date=2026-12-14 devname="Bür1-FW01" devid=FG100')).toBe(false);
    expect(regexTest(posix("^.{2}x"), "ééx")).toBe(false);
    expect(regexTest(posix("^.{4}x"), "ééx")).toBe(true);
    expect(regexTest(posix("^[^a-z]x$"), "éx")).toBe(false);
    expect(regexTest(posix("^.$"), "😀")).toBe(false);
    expect(regexTest(posix("fehler: übertragung", true), "FEHLER: ÜBERTRAGUNG")).toBe(false);
    expect(regexTest(posix("fehler: übertragung", true), "FEHLER: übertragung")).toBe(true);
    // a quantifier after a character of two bytes repeats its last byte
    expect(regexExec(posix("ü+"), "üü")!.groups[0]).toBe("ü");
    // [ü] is its two bytes, each one a member; offsets are given in the string
    expect(regexExec(posix("b[ü]"), "ébü")).toMatchObject({ index: 1, groups: ["b\ufffd"] });
    expect(regexExec(posix("[0-9]+"), "ü12")).toMatchObject({ index: 1, end: 3, groups: ["12"] });
  });

  it("finds match N behind the one before, as a text of its own, within one budget", () => {
    expect(regexExecNth(posix("[0-9]+"), "a1b22c333", 2)!.groups[0]).toBe("333");
    expect(regexExecNth(posix("[0-9]+"), "a1b22c333", 3)).toBeNull();
    // ^ holds where each next search starts (rsyslog runs regexec on what is left)
    expect(regexExecNth(posix("^a"), "aab", 1)).toMatchObject({ index: 1, groups: ["a"] });
    expect(regexExecNth(posix("x*"), "abc", 5)).toMatchObject({ index: 0, end: 0 });
    const budget = regexBudget(50_000);
    const t0 = performance.now();
    expect(regexExecNth(posix("a|a.*b"), "a".repeat(10_000), 999_999_999, budget)).toBeUndefined();
    expect(budget.left).toBeLessThan(0);
    expect(regexTest(posix("a"), "a", budget)).toBeUndefined(); // the budget is spent
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it("knows the groups inside a look-around and inside a repeat", () => {
    expect([...perl("^(?=/x/([^/]+)/)(y)").lookGroups]).toEqual([1]);
    expect([...posix("([a-z]*[0-9]*)+").repeatedGroups]).toEqual([1]);
    expect([...posix("^([^ ]+ ?){1,3}(x)?").repeatedGroups]).toEqual([1]);
  });

  it("counts positions in characters, and gives offsets in the string", () => {
    const m = regexExec(perl("(é+)x"), "😀ééx")!;
    expect(m.groups[1]).toBe("éé");
    expect(m.index).toBe(2);
    expect(regexTest(perl("^.$"), "😀")).toBe(true);
  });
});
