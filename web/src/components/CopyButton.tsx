import { useCallback, useEffect, useRef, useState } from "react";

export type CopyResult = "copied" | "prompted" | "failed";

/** Copy text to the clipboard; without one (Splunk Web over plain HTTP, or not allowed) it
 * is offered in a prompt to copy from. */
export async function copyText(
  text: string,
  promptLabel: string,
  env: { clipboard?: Pick<Clipboard, "writeText">; prompt?: (message: string, value: string) => unknown } = {
    clipboard: typeof navigator !== "undefined" ? navigator.clipboard : undefined,
    prompt: typeof window !== "undefined" ? (m, v) => window.prompt(m, v) : undefined,
  },
): Promise<CopyResult> {
  try {
    if (!env.clipboard) throw new Error("no clipboard");
    await env.clipboard.writeText(text);
    return "copied";
  } catch {
    try {
      if (!env.prompt) return "failed";
      env.prompt(promptLabel, text);
      return "prompted";
    } catch {
      return "failed";
    }
  }
}

/**
 * Copying with feedback, the one way every Copy button does it: ``state`` is "copied" for
 * ``ms`` after a copy (or "failed" when neither the clipboard nor a prompt worked), and
 * ``status`` is the text for a live region that is always there (a status announced when
 * it appears with its text is often not read). The timer is cleared on unmount.
 */
export function useCopy(ms = 1500) {
  const [state, setState] = useState<"copied" | "failed" | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = useCallback(async (text: string, promptLabel: string) => {
    const r = await copyText(text, promptLabel);
    clearTimeout(timer.current);
    setState(r === "prompted" ? null : r);
    if (r === "copied") timer.current = setTimeout(() => setState(null), ms);
    return r;
  }, [ms]);
  return { state, copied: state === "copied", copy, status: state === "copied" ? "Copied to the clipboard" : "" };
}

/** The live region of a useCopy: mount it with the button, it says "Copied" when copied. */
export function CopyStatus({ text }: { text: string }) {
  return <span role="status" className="visually-hidden">{text}</span>;
}

/** A small button that copies text, says "Copied" briefly, and falls back to a prompt. */
export function CopyButton({ text, label, className = "btn btn-small" }: { text: string; label: string; className?: string }) {
  const { copied, copy, status } = useCopy(1500);
  return (
    <>
      <button type="button" className={className} onClick={() => void copy(text, label)} title={label}>{copied ? "Copied" : label}</button>
      <CopyStatus text={status} />
    </>
  );
}
