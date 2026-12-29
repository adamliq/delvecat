import { useCatalog } from "../lib/CatalogContext";

/** Which stack an object is from, beside its name, when the catalog holds more than one stack:
 * otherwise two objects of one name (main on acme and on acme-stg) read as the same row twice. */
export function StackTag({ instance }: { instance?: string }) {
  const { catalog } = useCatalog();
  if (!instance || catalog.bundle.instances.length < 2) return null;
  const name = catalog.bundle.instances.find((i) => i.id === instance)?.name ?? instance;
  // The tag shows the short id; screen readers get the stack's full name (the title reaches only a mouse).
  return <span className="stack-tag" title={`Stack: ${name}`}><span className="visually-hidden">on {name}</span><span aria-hidden="true">{instance}</span></span>;
}
