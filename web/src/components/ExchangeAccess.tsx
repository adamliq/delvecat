import { useMemo, useState } from "react";
import type { CatalogBundle } from "../generated/catalog";
import { EXCHANGE_ROLES_EXPECTED, indexReaders, readRolesNow, rolesFromCatalog, type RoleIndexes } from "../lib/exchangeAccess";

/**
 * Who can search the exchange index (import panels): every role that can, and a warning for
 * those beyond admins and publishers, whose users can read every catalog sent there outside
 * the app's own permissions. From the roles the last build read; Check now reads them again
 * with your own session (read only).
 */
export function ExchangeAccess({ index, bundle, canRead = true, initialNow }: {
  index: string;
  bundle: Pick<CatalogBundle, "instances" | "entities"> | null | undefined;
  /** Whether Check now is offered (inside Splunk). */
  canRead?: boolean;
  /** Roles read now (tests). */
  initialNow?: RoleIndexes[] | null;
}) {
  const fromCatalog = useMemo(() => {
    if (!bundle) return [];
    const own = new Set(bundle.instances.filter((i) => !i.imported).map((i) => i.id));
    return rolesFromCatalog(bundle.entities.filter((e) => e.type === "role"), own);
  }, [bundle]);
  // undefined: not read now; null: this account may not list the roles.
  const [now, setNow] = useState<RoleIndexes[] | null | undefined>(initialNow);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const roles = now ?? fromCatalog;
  const readers = indexReaders(roles, index);
  const unexpected = readers.filter((r) => r.unexpected);
  const check = async () => {
    setBusy(true);
    setError(null);
    try {
      setNow(await readRolesNow());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const source = now ? "as Splunk has them now (as your account sees them)" : "as the last build read them";
  const how = (r: (typeof readers)[number]) => `${r.pattern === index ? "named" : `through ${r.pattern}`}${r.inherited ? ", from an imported role" : ""}`;
  return (
    <div className="exchange-access small">
      {!roles.length ? (
        <p className="muted">
          Which roles can search index <code>{index}</code> is not known: the last build read no roles (the Roles and users
          part).{now === null && " Your account may not list the roles either."}
        </p>
      ) : unexpected.length ? (
        <p className="notice">
          <span className="status-label status-warning">Warning</span> {unexpected.length === 1 ? "1 role" : `${unexpected.length} roles`} beyond
          admins and publishers can search index <code>{index}</code>, {source}: {unexpected.map((r) => <span key={r.role}><code>{r.role}</code> ({how(r)}) </span>)}
          Their users can read every catalog sent there, whatever the app&apos;s own permissions. Take the index out of
          their <em>Indexes</em> (srchIndexesAllowed), or name the index with a leading underscore, which <code>*</code> does not cover.
        </p>
      ) : readers.length ? (
        <p className="muted">
          On this search head, only {readers.map((r) => r.role).join(", ")} can search index <code>{index}</code>, {source}.
        </p>
      ) : (
        <p className="muted">No role can search index <code>{index}</code>, {source}: imports need a role of yours that can ({EXCHANGE_ROLES_EXPECTED.slice(0, 3).join(", ")}).</p>
      )}
      {roles.length > 0 && (
        <p className="muted">
          These are this search head&apos;s roles only: another search head that searches the same indexers (a slave that
          shares them, say) applies its own roles, and those that cover the index there can read every catalog sent to it too.
        </p>
      )}
      {canRead && (
        <p>
          <button type="button" className="link-btn small" disabled={busy} onClick={() => void check()}>{busy ? "Reading the roles…" : "Check the roles now"}</button>
          {now === null && <span className="muted"> Your account may not list the roles: the list above is the last build&apos;s.</span>}
          {error && <span className="error"> {error}</span>}
        </p>
      )}
    </div>
  );
}
