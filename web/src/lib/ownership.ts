/**
 * What a Splunk user owns, and what stops when the account is removed: Splunk skips the
 * scheduled searches of a user it no longer has (orphaned searches), a token issued to the
 * user stops working, and objects shared only with the user (private) go with the account.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { isDetection } from "./coverage";
import { pluralTypeLabel, typeLabel } from "./labels";
import { inOrder } from "./order";

export type OwnedKind = "detection" | "scheduled" | "token" | "other";

export interface Owned {
  entity: Entity;
  kind: OwnedKind;
  /** What happens to it when the account goes, in words; undefined when nothing stops. */
  stops?: string;
}

export interface OwnedGroup {
  kind: OwnedKind;
  /** What one of them is called, and several. */
  label: string;
  many: string;
  items: Owned[];
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

const owners = new WeakMap<Catalog, Map<string, Entity[]>>();

/** stack | owner → the objects it owns, made once per catalog. A token is owned by the user
 * it is issued to. */
function ownerIndex(catalog: Catalog): Map<string, Entity[]> {
  let m = owners.get(catalog);
  if (m) return m;
  m = new Map();
  for (const e of catalog.entities) {
    if (e.type === "user") continue;
    const who = e.type === "authToken" ? (props(e).user as string | undefined) ?? e.owner : e.owner;
    if (!who) continue;
    const k = `${e.instance}|${who}`;
    let list = m.get(k);
    if (!list) m.set(k, (list = []));
    list.push(e);
  }
  owners.set(catalog, m);
  return m;
}

function kindOf(e: Entity): OwnedKind {
  if (isDetection(e)) return "detection";
  if (e.type === "authToken") return "token";
  if ((e.type === "savedSearch" || e.type === "scheduledView") && props(e).isScheduled) return "scheduled";
  return "other";
}

function stopsOf(e: Entity, kind: OwnedKind): string | undefined {
  if (e.disabled) return undefined;
  if (kind === "detection") return props(e).isScheduled === false ? undefined : "Stops running (orphaned search)";
  if (kind === "scheduled") return "Stops running (orphaned search)";
  if (kind === "token") return "Stops working";
  if (e.sharing === "user") return "Removed with the account (private)";
  return undefined;
}

const ORDER: OwnedKind[] = ["detection", "scheduled", "token", "other"];
const LABEL: Record<Exclude<OwnedKind, "other">, [string, string]> = {
  detection: ["detection", "detections"], scheduled: ["scheduled search", "scheduled searches"], token: ["token", "tokens"],
};

/** A user's objects on its own stack, grouped: detections, scheduled searches and tokens
 * first, then the rest by type. */
export function ownedBy(catalog: Catalog, user: Entity): OwnedGroup[] {
  const list = ownerIndex(catalog).get(`${user.instance}|${user.name}`) ?? [];
  const groups = new Map<string, OwnedGroup>();
  for (const e of list) {
    const kind = kindOf(e);
    const key = kind === "other" ? `other|${e.type}` : kind;
    let g = groups.get(key);
    if (!g) {
      const [label, many] = kind === "other" ? [typeLabel(e.type).toLowerCase(), pluralTypeLabel(e.type).toLowerCase()] : LABEL[kind];
      groups.set(key, (g = { kind, label, many, items: [] }));
    }
    g.items.push({ entity: e, kind, ...(stopsOf(e, kind) ? { stops: stopsOf(e, kind) } : {}) });
  }
  for (const g of groups.values()) g.items.sort((a, b) => inOrder(a.entity.displayName ?? a.entity.name, b.entity.displayName ?? b.entity.name));
  return [...groups.values()].sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || inOrder(a.label, b.label));
}

/** "2 detections, 1 scheduled search and 3 tokens": the groups' counts in words. */
export function countWords(groups: { label: string; many: string; n: number }[]): string {
  const parts = groups.filter((g) => g.n > 0).map((g) => `${g.n.toLocaleString()} ${g.n === 1 ? g.label : g.many}`);
  return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0] ?? "";
}
