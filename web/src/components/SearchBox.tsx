import { useEffect, useRef, useState, type InputHTMLAttributes } from "react";

/** Typing pause after which the text is passed on. */
export const SEARCH_WAIT_MS = 200;

type Props = Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "type"> & {
  value: string;
  onChange: (value: string) => void;
  wait?: number;
};

/**
 * A search box that keeps what is typed itself and passes it on after a short pause (or at
 * once on Enter or leaving the box), like the filter bar's: bound straight to the address,
 * each keystroke would be a navigation and a refilter. A change made elsewhere (Clear
 * filters, Back) still replaces the text.
 */
export function SearchBox({ value, onChange, wait = SEARCH_WAIT_MS, onKeyDown, onBlur, ...rest }: Props) {
  const [text, setText] = useState(value);
  const sent = useRef(value);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const latest = useRef(onChange);
  useEffect(() => { latest.current = onChange; });
  useEffect(() => {
    if (value === sent.current) return;
    sent.current = value;
    clearTimeout(timer.current);
    setText(value);
  }, [value]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const send = (v: string) => {
    clearTimeout(timer.current);
    if (v === sent.current) return;
    sent.current = v;
    latest.current(v);
  };
  return (
    <input {...rest} type="search" value={text}
      onChange={(e) => {
        const v = e.target.value;
        setText(v);
        clearTimeout(timer.current);
        timer.current = setTimeout(() => send(v), wait);
      }}
      onKeyDown={(e) => { if (e.key === "Enter") send(text); onKeyDown?.(e); }}
      onBlur={(e) => { send(text); onBlur?.(e); }} />
  );
}
