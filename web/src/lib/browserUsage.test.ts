import { describe, expect, it } from "vitest";
import { fmtBytes, heapNow, storageNow } from "./browserUsage";

describe("browser usage", () => {
  it("reads the heap where the browser gives it, and nothing elsewhere", () => {
    const chrome = { memory: { usedJSHeapSize: 300 * 2 ** 20, jsHeapSizeLimit: 4 * 2 ** 30 } } as unknown as Performance;
    expect(heapNow(chrome)).toEqual({ used: 300 * 2 ** 20, limit: 4 * 2 ** 30 });
    expect(heapNow({} as Performance)).toBeUndefined();
    expect(heapNow(undefined)).toBeUndefined();
  });

  it("reads what is stored, and copes with a browser that refuses", async () => {
    expect(await storageNow({ estimate: async () => ({ usage: 2 ** 30, quota: 10 * 2 ** 30 }) } as StorageManager)).toEqual({ used: 2 ** 30, quota: 10 * 2 ** 30 });
    expect(await storageNow({ estimate: async () => { throw new Error("no"); } } as unknown as StorageManager)).toBeUndefined();
    expect(await storageNow(undefined)).toBeUndefined();
  });

  it("formats bytes", () => {
    expect(fmtBytes(300 * 2 ** 20)).toBe("300 MB");
    expect(fmtBytes(1.7 * 2 ** 30)).toBe("1.7 GB");
    expect(fmtBytes(10)).toBe("1 MB");
  });
});
