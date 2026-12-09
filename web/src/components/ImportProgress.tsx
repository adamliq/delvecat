import { Progress } from "./Progress";

/** How far an import has got: a bar and "42% · writing the catalog (part 3 of 9)". Without a
 * percent (a step whose length is not known), the step only, with a moving bar. */
export function ImportProgress({ percent, stage }: { percent?: number; stage: string }) {
  const known = typeof percent === "number" && Number.isFinite(percent);
  return <Progress share={known ? percent / 100 : undefined} stage={stage} label="Import" />;
}
