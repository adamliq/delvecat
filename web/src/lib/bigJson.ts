/**
 * JSON too large for one string. Browsers cap a string at about 512 million characters,
 * and a catalog of a million objects is about 700 MB of JSON, so `JSON.parse(text)` cannot
 * even be given it. This reads the UTF-8 bytes instead: a value that fits under `limit`
 * bytes is parsed as usual; a larger object is read member by member and a larger list a
 * few MB of items at a time, so no single string comes near the cap.
 */

import { throwIfAborted } from "./limited";

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const OPEN_OBJ = 0x7b;
const CLOSE_OBJ = 0x7d;
const OPEN_ARR = 0x5b;
const CLOSE_ARR = 0x5d;
const COMMA = 0x2c;
const COLON = 0x3a;

/** Values up to this size are parsed in one go (bytes; well under the string cap). */
export const WHOLE_LIMIT = 256 * 1048576;
/** List items are parsed in groups of about this many bytes. */
const BATCH = 8 * 1048576;

const decoder = new TextDecoder();

export class TooLargeJson extends Error {}

const isSpace = (c: number) => c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09;

function skipSpace(b: Uint8Array, i: number, end: number): number {
  while (i < end && isSpace(b[i])) i++;
  return i;
}

/** The index just past the string that starts (with its quote) at i. */
function stringEnd(b: Uint8Array, i: number, end: number): number {
  // A plain loop: faster in V8 than indexOf for a catalog's many short strings (measured).
  for (i++; i < end; i++) {
    const c = b[i];
    if (c === BACKSLASH) i++;
    else if (c === QUOTE) return i + 1;
  }
  throw new SyntaxError("Unterminated string in JSON");
}

/** The index just past the value that starts at i. */
function valueEnd(b: Uint8Array, i: number, end: number): number {
  const c = b[i];
  if (c === QUOTE) return stringEnd(b, i, end);
  if (c === OPEN_OBJ || c === OPEN_ARR) {
    let depth = 0;
    for (; i < end; i++) {
      const x = b[i];
      if (x === QUOTE) i = stringEnd(b, i, end) - 1;
      else if (x === OPEN_OBJ || x === OPEN_ARR) depth++;
      else if ((x === CLOSE_OBJ || x === CLOSE_ARR) && --depth === 0) return i + 1;
    }
    throw new SyntaxError("Unterminated object or list in JSON");
  }
  while (i < end && b[i] !== COMMA && b[i] !== CLOSE_OBJ && b[i] !== CLOSE_ARR && !isSpace(b[i])) i++;
  return i;
}

/** The index just past the object or list that starts at i if it ends within `cap` bytes,
 * else -1 (it is read piece by piece instead: no scan of the whole value first). */
function valueEndWithin(b: Uint8Array, i: number, end: number, cap: number): number {
  const stop = Math.min(end, i + cap);
  let depth = 0;
  for (; i < stop; i++) {
    const x = b[i];
    if (x === QUOTE) {
      // A string that runs past the cap: the value is larger than the cap.
      for (i++; i < stop; i++) {
        const y = b[i];
        if (y === BACKSLASH) i++;
        else if (y === QUOTE) break;
      }
      if (i >= stop) return -1;
    } else if (x === OPEN_OBJ || x === OPEN_ARR) depth++;
    else if ((x === CLOSE_OBJ || x === CLOSE_ARR) && --depth === 0) return i + 1;
  }
  if (stop === end) throw new SyntaxError("Unterminated object or list in JSON");
  return -1;
}

const parseSlice = (b: Uint8Array, start: number, end: number) => JSON.parse(decoder.decode(b.subarray(start, end)));

function expect(b: Uint8Array, i: number, c: number) {
  if (b[i] !== c) throw new SyntaxError(`Expected '${String.fromCharCode(c)}' at byte ${i} in JSON`);
}

/** Parses the value that starts at i, returning it and the index just past it. A value
 * that ends within `limit` bytes is parsed in one go; a larger object member by member and a
 * larger list in groups of items, yielding after each group so a caller can let the browser
 * breathe (parseJsonBytesAsync). Each byte is scanned once here (and once by JSON.parse). */
function* parseValue(b: Uint8Array, i: number, end: number, limit: number): Generator<void, [unknown, number]> {
  const c = b[i];
  if (c !== OPEN_OBJ && c !== OPEN_ARR) {
    const e = valueEnd(b, i, end);
    if (e - i > limit) throw new TooLargeJson("A single value in the JSON is too large to read.");
    return [parseSlice(b, i, e), e];
  }
  const whole = valueEndWithin(b, i, end, limit);
  if (whole >= 0) return [parseSlice(b, i, whole), whole];
  if (c === OPEN_OBJ) {
    const out: Record<string, unknown> = {};
    i = skipSpace(b, i + 1, end);
    if (b[i] === CLOSE_OBJ) return [out, i + 1];
    for (;;) {
      expect(b, i, QUOTE);
      const keyEnd = stringEnd(b, i, end);
      const key = parseSlice(b, i, keyEnd) as string;
      i = skipSpace(b, keyEnd, end);
      expect(b, i, COLON);
      i = skipSpace(b, i + 1, end);
      const [value, vEnd] = yield* parseValue(b, i, end, limit);
      out[key] = value;
      i = skipSpace(b, vEnd, end);
      if (b[i] === CLOSE_OBJ) return [out, i + 1];
      expect(b, i, COMMA);
      i = skipSpace(b, i + 1, end);
    }
  }
  const out: unknown[] = [];
  const batch = Math.min(BATCH, limit);
  let from = -1; // the group of small items not parsed yet: bytes [from, last)
  let last = -1;
  const flush = () => {
    if (from < 0) return false;
    // a loop, not push(...items): hundreds of thousands of items overflow the stack
    for (const item of JSON.parse("[" + decoder.decode(b.subarray(from, last)) + "]") as unknown[]) out.push(item);
    from = last = -1;
    return true;
  };
  i = skipSpace(b, i + 1, end);
  if (b[i] === CLOSE_ARR) return [out, i + 1];
  for (;;) {
    const x = b[i];
    let vEnd = x === OPEN_OBJ || x === OPEN_ARR ? valueEndWithin(b, i, end, batch) : valueEnd(b, i, end);
    if (vEnd < 0) {
      if (flush()) yield;
      const [item, e] = yield* parseValue(b, i, end, limit);
      out.push(item);
      vEnd = e;
    } else {
      if (from < 0) from = i;
      last = vEnd;
      if (last - from >= batch && flush()) yield;
    }
    i = skipSpace(b, vEnd, end);
    if (b[i] === CLOSE_ARR) {
      flush();
      return [out, i + 1];
    }
    expect(b, i, COMMA);
    i = skipSpace(b, i + 1, end);
  }
}

function* parseAll(bytes: Uint8Array, limit: number): Generator<void, unknown> {
  let start = 0;
  let end = bytes.length;
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) start = 3; // BOM
  start = skipSpace(bytes, start, end);
  while (end > start && isSpace(bytes[end - 1])) end--;
  if (end - start <= limit) return parseSlice(bytes, start, end);
  if (bytes[start] !== OPEN_OBJ && bytes[start] !== OPEN_ARR) throw new TooLargeJson("A single value in the JSON is too large to read.");
  const [value, vEnd] = yield* parseValue(bytes, start, end, limit);
  if (skipSpace(bytes, vEnd, end) !== end) throw new SyntaxError("Unexpected data after JSON");
  return value;
}

/** Parse JSON given as UTF-8 bytes, however large. */
export function parseJsonBytes(bytes: Uint8Array, limit = WHOLE_LIMIT): unknown {
  const run = parseAll(bytes, limit);
  for (;;) { const r = run.next(); if (r.done) return r.value; }
}

/** Groups parsed between pauses by parseJsonBytesAsync (bytes): tens of milliseconds each. */
export const ASYNC_LIMIT = 2 * 1048576;
const pause = () => new Promise<void>((r) => setTimeout(r, 0));

/** Like parseJsonBytes, a few MB at a time with a pause between, so a large catalog file
 * is read without freezing the page (no single task of more than tens of milliseconds). */
export async function parseJsonBytesAsync(bytes: Uint8Array, limit = ASYNC_LIMIT, signal?: AbortSignal): Promise<unknown> {
  const run = parseAll(bytes, limit);
  for (;;) {
    const r = run.next();
    if (r.done) return r.value;
    await pause();
    // A newer load replaced this one: stop reading.
    throwIfAborted(signal);
  }
}
