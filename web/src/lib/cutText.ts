/**
 * Cutting a name to fit, at a word boundary. A control's visible text must be part of its
 * accessible name, word for word (WCAG 2.5.3, axe's label-content-name-mismatch): speech input
 * users say what they see. A name cut inside a word ("splunk_web_serv…") shows a word the name
 * does not have; cut between words ("splunk_web…") it shows the first words of the name.
 */

const WORD = /[\p{L}\p{N}]/u;

/** ``text`` cut to at most ``n`` characters, the ellipsis included, ending after a whole word
 * when one ends in the second half of the room (else cut where the room ends). */
export function cutAtWord(text: string, n: number): string {
  if (text.length <= n) return text;
  let cut = text.slice(0, Math.max(1, n - 1));
  if (WORD.test(text[cut.length] ?? "") && WORD.test(cut[cut.length - 1] ?? "")) {
    let i = cut.length - 1;
    while (i >= 0 && WORD.test(cut[i])) i--;
    if (i + 1 >= cut.length / 2) cut = cut.slice(0, i + 1);
  }
  // No stray separator or bracket before the ellipsis ("service (…").
  const trimmed = cut.replace(/[^\p{L}\p{N}]+$/u, "");
  return `${trimmed || cut}…`;
}

/** The end of ``text`` in at most ``n`` characters, the ellipsis first, starting at a whole
 * word when one starts in the first half of the room. */
export function cutStartAtWord(text: string, n: number): string {
  if (text.length <= n) return text;
  let tail = text.slice(-Math.max(1, n - 1));
  const before = text[text.length - tail.length - 1] ?? "";
  if (WORD.test(before) && WORD.test(tail[0])) {
    let i = 0;
    while (i < tail.length && WORD.test(tail[i])) i++;
    if (i <= tail.length / 2) tail = tail.slice(i);
  }
  // No stray separator after the ellipsis ("…_cccc.log"); a path keeps its slash.
  const trimmed = tail.replace(/^[^\p{L}\p{N}/\\]+/u, "");
  return `…${trimmed || tail}`;
}
