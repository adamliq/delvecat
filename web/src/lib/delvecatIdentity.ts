import type { Instance } from "../generated/catalog";

/** This Delvecat's role: master (other stacks send their catalogs to it) or slave (it
 * sends its catalog to a master). Kept small: the top bar loads it on every page. */
export type DelvecatRole = "master" | "slave";

/** A host name the build takes: letters, digits, . - and _. */
export const isHostName = (v: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/.test(v);

/** This Delvecat's role and host name, from the catalog's own (not imported) instance
 * that carries them: shown in the top bar. */
export function delvecatIdentity(instances: Instance[]): { role?: DelvecatRole; hostName?: string } | undefined {
  for (const i of instances) {
    if (i.imported) continue;
    const p = (i.properties ?? {}) as Record<string, unknown>;
    const role = p.delvecatRole === "master" || p.delvecatRole === "slave" ? (p.delvecatRole as DelvecatRole) : undefined;
    const hostName = typeof p.delvecatHostName === "string" && isHostName(p.delvecatHostName) ? p.delvecatHostName : undefined;
    if (role || hostName) return { role, hostName };
  }
  return undefined;
}

