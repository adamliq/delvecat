import { useCallback, useEffect, useRef, useState } from "react";
import { useHistoryParams } from "./urlState";

/**
 * A text filter kept in the address under ``key``, so Back, a reload and a shared link keep
 * it. The box shows its own copy of the text: read back from the address on every keystroke,
 * a list that takes a moment to filter dropped letters. Each change replaces the history
 * entry (typing is not a step Back should undo). A change from elsewhere (Back) still wins.
 */
export function useUrlText(key: string): [string, (value: string) => void] {
  const [params, setParams] = useHistoryParams();
  const fromUrl = params.get(key) ?? "";
  const [text, setText] = useState(fromUrl);
  const sent = useRef(fromUrl);
  useEffect(() => {
    if (fromUrl === sent.current) return;
    sent.current = fromUrl;
    setText(fromUrl);
  }, [fromUrl]);
  const set = useCallback((value: string) => {
    setText(value);
    sent.current = value;
    setParams((p) => {
      const n = new URLSearchParams(p);
      if (value) n.set(key, value);
      else n.delete(key);
      return n;
    }, { replace: true });
  }, [key, setParams]);
  return [text, set];
}

/** The same for an on/off choice ("1" in the address while on). */
export function useUrlFlag(key: string): [boolean, (on: boolean) => void] {
  const [params, setParams] = useHistoryParams();
  const on = params.get(key) === "1";
  const set = useCallback((v: boolean) => setParams((p) => {
    const n = new URLSearchParams(p);
    if (v) n.set(key, "1");
    else n.delete(key);
    return n;
  }, { replace: true }), [key, setParams]);
  return [on, set];
}
