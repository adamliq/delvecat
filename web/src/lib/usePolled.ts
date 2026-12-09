import { useEffect, useState } from "react";

/** ``read()`` a few times a second while ``active`` (how far some background work has got),
 * for a progress bar. */
export function usePolled<T>(read: () => T, active: boolean, deps: unknown[], everyMs = 300): T {
  const [value, setValue] = useState(read);
  useEffect(() => {
    if (!active) return;
    setValue(read());
    const t = setInterval(() => setValue(read()), everyMs);
    return () => clearInterval(t);
  }, [active, everyMs, ...deps]); // eslint-disable-line react-hooks/exhaustive-deps
  return value;
}
