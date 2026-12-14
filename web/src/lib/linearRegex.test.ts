import { describe, expect, it } from "vitest";
import { compileRegex, regexExec, regexTest } from "./linearRegex";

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

  it("counts positions in characters, and gives offsets in the string", () => {
    const m = regexExec(perl("(é+)x"), "😀ééx")!;
    expect(m.groups[1]).toBe("éé");
    expect(m.index).toBe(2);
    expect(regexTest(perl("^.$"), "😀")).toBe(true);
  });
});
