import type { ReactNode } from "react";

/** Short text whose fuller meaning (an exact time behind "3 days ago", a cut name) is in a
 * hover title. A title on text that cannot take focus reaches neither the keyboard nor most
 * screen readers, so the same words follow as visually hidden text. */
export function Titled({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <span className={className} title={title}>
      {children}<span className="visually-hidden"> ({title})</span>
    </span>
  );
}
