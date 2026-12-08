/**
 * The word index behind text search: each object's fields split into words, and for each
 * word the objects (and fields) holding it. It matches as the search page always has (every
 * word of the query must be found, as itself, as the start of a longer word, or for words of
 * five letters or more, with a letter or so wrong) and ranks with BM25, field boosts and
 * lower weights for longer and misspelt matches.
 *
 * Kept small: half a million objects hold 6.6 million (word, field, object) entries, and an
 * index of maps per word held 400 MB of the page's memory, which made every garbage
 * collection long. Here the entries are numbers in one typed array, sorted by word once
 * every object has been added.
 */

/** Words are split at whitespace and the separators Splunk names and SPL use. */
export const splitWords = (text: string): string[] => text.split(/[\s_\-:./`|=,()[\]"'*@]+/).filter(Boolean);

/** Why an object matched: the words found and the fields they were found in. */
export interface WordMatch {
  terms: string[];
  fields: string[];
}

export interface WordHit {
  /** The object's number (the order it was added in). */
  doc: number;
  match: WordMatch;
}

/** BM25 (as MiniSearch: k 1.2, b 0.7, d 0.5) and the weights of longer and misspelt words. */
const K = 1.2, B = 0.7, D = 0.5;
const PREFIX_WEIGHT = 0.375, FUZZY_WEIGHT = 0.45, MAX_FUZZY = 6;
/** Entries: object × 256 + field × 16 + times in the field (at most 15). */
const DOC = 256, FIELD = 16, MAX_TF = 15;

export class WordIndex {
  private readonly nf: number;
  private readonly boosts: Float64Array;
  private count = 0;
  /** Words per object and field (distinct words, as written). */
  private lengths = new Uint16Array(0);
  private readonly lengthSum: Float64Array;

  // While objects are being added: each word's number and its entries.
  private ids: Map<string, number> | null = new Map();
  private lists: number[][] | null = [];
  private readonly tf = new Map<string, number>();

  // Once sealed: the words in order and each one's entries, in one array.
  private words: string[] = [];
  private start = new Int32Array(1);
  private entries: Int32Array | Float64Array = new Int32Array(0);

  constructor(private readonly fields: readonly string[], boost: Record<string, number> = {}) {
    if (fields.length > FIELD) throw new Error("At most 16 fields");
    this.nf = fields.length;
    this.boosts = Float64Array.from(fields, (f) => boost[f] ?? 1);
    this.lengthSum = new Float64Array(this.nf);
  }

  /** How many objects have been added. */
  get size(): number {
    return this.count;
  }

  get sealed(): boolean {
    return this.lists === null;
  }

  /** Add the next object: its fields' text, in the order of ``fields``. Returns its number. */
  add(values: readonly (string | undefined)[]): number {
    if (!this.ids || !this.lists) throw new Error("The word index is sealed");
    const doc = this.count++;
    const nf = this.nf;
    if (this.lengths.length < this.count * nf) {
      const more = new Uint16Array(Math.max(1024, this.lengths.length * 2));
      more.set(this.lengths);
      this.lengths = more;
    }
    for (let f = 0; f < nf; f++) {
      const text = values[f];
      if (!text) continue;
      const words = splitWords(text);
      const length = Math.min(65535, new Set(words).size);
      this.lengths[doc * nf + f] = length;
      this.lengthSum[f] += length;
      const tf = this.tf;
      tf.clear();
      for (const w of words) {
        const t = w.toLowerCase();
        tf.set(t, (tf.get(t) ?? 0) + 1);
      }
      for (const [t, n] of tf) {
        let id = this.ids.get(t);
        if (id === undefined) {
          id = this.lists.length;
          this.ids.set(t, id);
          this.lists.push([]);
        }
        this.lists[id].push(doc * DOC + f * FIELD + Math.min(n, MAX_TF));
      }
    }
    return doc;
  }

  /** Put the words in order and their entries in one array (after the last add). */
  seal(): void {
    const steps = this.sealSteps();
    while (!steps.next().done);
  }

  /** seal() in steps (half a million objects: about 400 ms), yielding between them. */
  *sealSteps(): Generator<void, void> {
    if (!this.ids || !this.lists) return;
    const ids = this.ids, lists = this.lists;
    const terms = [...ids.keys()];
    yield;
    // Code-unit order (search compares the same way), in runs merged pairwise: one sort of
    // 160,000 words with a comparator is a long task.
    let order = Int32Array.from(terms.keys());
    const RUN = 8192;
    const cmp = (a: number, b: number) => (terms[a] < terms[b] ? -1 : terms[a] > terms[b] ? 1 : 0);
    for (let i = 0; i < order.length; i += RUN) {
      order.subarray(i, i + RUN).sort(cmp);
      yield;
    }
    for (let w = RUN; w < order.length; w *= 2) {
      const out = new Int32Array(order.length);
      for (let lo = 0; lo < order.length; lo += 2 * w) {
        const mid = Math.min(lo + w, order.length), hi = Math.min(lo + 2 * w, order.length);
        let i = lo, j = mid, k = lo;
        while (i < mid && j < hi) out[k++] = cmp(order[j], order[i]) < 0 ? order[j++] : order[i++];
        while (i < mid) out[k++] = order[i++];
        while (j < hi) out[k++] = order[j++];
      }
      order = out;
      yield;
    }
    let total = 0;
    for (const l of lists) total += l.length;
    const start = new Int32Array(terms.length + 1);
    // Entries fit 32 bits up to 8 million objects.
    const entries = this.count * DOC < 2 ** 31 ? new Int32Array(total) : new Float64Array(total);
    let at = 0;
    for (let i = 0; i < order.length; i++) {
      start[i] = at;
      const l = lists[order[i]];
      for (let j = 0; j < l.length; j++) entries[at + j] = l[j];
      at += l.length;
      if (i % 20000 === 19999) yield;
    }
    start[order.length] = at;
    // Added to while sealing (search seals at once): start again with every word.
    if (this.lists !== lists || ids.size !== terms.length) return yield* this.sealSteps();
    this.words = Array.from(order, (i) => terms[i]);
    this.start = start;
    this.entries = entries;
    this.ids = null;
    this.lists = null;
    this.tf.clear();
    if (this.lengths.length > this.count * this.nf) this.lengths = this.lengths.slice(0, this.count * this.nf);
  }

  /** Position of the first word not before ``t``. */
  private lowerBound(t: string): number {
    let lo = 0, hi = this.words.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.words[mid] < t) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  /**
   * The objects holding every word of ``query``, best first (ties in the order added), and
   * why each matched. Seals the index if it is not yet.
   */
  search(query: string): WordHit[] {
    this.seal();
    const qs = splitWords(query).map((w) => w.toLowerCase());
    const n = this.count;
    if (!qs.length || !n) return [];
    const nf = this.nf;
    const score = new Float64Array(n);
    const mask = new Uint16Array(n);
    /** How many query words each object has matched so far. */
    const seen = new Uint8Array(n);
    /** Per object, the words it matched (numbers of words); most hold one per query word. */
    const terms: (number[] | undefined)[] = [];
    const avg = Float64Array.from(this.lengthSum, (s) => s / n);
    const df = new Int32Array(nf);
    let touched: Int32Array | null = null;

    for (let qi = 0; qi < qs.length; qi++) {
      const q = qs[qi];
      const need = qi; // objects that matched every earlier query word
      const now: number[] = [];
      const visit = (w: number, weight: number) => {
        const a = this.start[w], z = this.start[w + 1];
        df.fill(0);
        for (let j = a; j < z; j++) df[(this.entries[j] % DOC) >> 4]++;
        for (let j = a; j < z; j++) {
          const v = this.entries[j];
          const doc = Math.floor(v / DOC), f = (v % DOC) >> 4, tf = v % FIELD;
          if (seen[doc] !== need && seen[doc] !== need + 1) continue;
          const fl = this.lengths[doc * nf + f];
          const idf = Math.log(1 + (n - df[f] + 0.5) / (df[f] + 0.5));
          score[doc] += weight * this.boosts[f] * idf * (D + (tf * (K + 1)) / (tf + K * (1 - B + (B * fl) / avg[f])));
          mask[doc] |= 1 << f;
          if (seen[doc] === need) {
            seen[doc] = need + 1;
            now.push(doc);
          }
          const list = terms[doc];
          if (!list) terms[doc] = [w];
          else if (list[list.length - 1] !== w && !list.includes(w)) list.push(w);
        }
      };
      const lo = this.lowerBound(q);
      // The word itself, then longer words starting with it.
      let hi = lo;
      while (hi < this.words.length && this.words[hi].startsWith(q)) hi++;
      if (lo < hi && this.words[lo] === q) visit(lo, 1);
      for (let w = lo; w < hi; w++) {
        const t = this.words[w];
        if (t.length === q.length) continue;
        visit(w, (PREFIX_WEIGHT * t.length) / (t.length + 0.3 * (t.length - q.length)));
      }
      // Words of five letters or more: others a letter or so away (not those started by it).
      if (q.length > 4) {
        const max = Math.min(MAX_FUZZY, Math.round(q.length * 0.2));
        for (let w = 0; w < this.words.length; w++) {
          if (w === lo) w = hi; // the prefix range is done
          if (w >= this.words.length) break;
          const t = this.words[w];
          if (Math.abs(t.length - q.length) > max) continue;
          const d = within(q, t, max);
          if (d > 0) visit(w, (FUZZY_WEIGHT * t.length) / (t.length + d));
        }
      }
      // Objects that matched earlier words but not this one drop out (their score is unused).
      touched = Int32Array.from(now);
      if (!touched.length) return [];
    }

    const docs = touched!.sort().sort((a, b) => score[b] - score[a]);
    const shared = new Map<string, WordMatch>();
    const hits: WordHit[] = new Array(docs.length);
    for (let i = 0; i < docs.length; i++) {
      const doc = docs[i];
      const ts = terms[doc]!;
      const key = `${ts.join(",")}|${mask[doc]}`;
      let match = shared.get(key);
      if (!match) {
        match = { terms: ts.map((w) => this.words[w]), fields: this.fields.filter((_, f) => mask[doc] & (1 << f)) };
        shared.set(key, match);
      }
      hits[i] = { doc, match };
    }
    return hits;
  }
}

/** Rows reused by ``within`` (it runs for every word of similar length, per query word). */
let rowA = new Int32Array(64), rowB = new Int32Array(64);

/** The edit distance between ``a`` and ``b`` if at most ``max``, else -1. */
function within(a: string, b: string, max: number): number {
  const m = a.length, n = b.length;
  if (rowA.length <= n) {
    rowA = new Int32Array(n * 2 + 1);
    rowB = new Int32Array(n * 2 + 1);
  }
  let prev = rowA, cur = rowB;
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    cur[0] = i;
    let best = i;
    const c = a.charCodeAt(i - 1);
    for (let j = 1; j <= n; j++) {
      const sub = prev[j - 1] + (c === b.charCodeAt(j - 1) ? 0 : 1);
      const ins = cur[j - 1] + 1, del = prev[j] + 1;
      const v = sub < ins ? (sub < del ? sub : del) : ins < del ? ins : del;
      cur[j] = v;
      if (v < best) best = v;
    }
    if (best > max) return -1;
    const t = prev;
    prev = cur;
    cur = t;
  }
  return prev[n] <= max ? prev[n] : -1;
}
