/** Says on every page that only one stack is shown, and offers the way back to all of them.
 * The choice is remembered in this browser and filters every page, while the stack select
 * that set it is cut short in the bar and folded into the Menu on phones: without this a
 * reader (or the next person on a shared screen) sees a part of the catalog unawares. */
export function ScopeBanner({ scope, instances, onShowAll }: {
  scope: string;
  instances: readonly { id: string; name?: string }[];
  onShowAll: () => void;
}) {
  if (!scope || instances.length < 2) return null;
  const it = instances.find((i) => i.id === scope);
  if (!it) return null;
  return (
    <p className="banner scope-banner" role="status">
      Showing only the stack <strong>{it.name ?? it.id}</strong>, of {instances.length} in this catalog.{" "}
      <button type="button" className="link-btn" onClick={onShowAll}>Show all stacks</button>
    </p>
  );
}

/** The stack select's hover text: the full name of the stack shown (the select is cut short). */
export function stackPickTitle(scope: string, instances: readonly { id: string; name?: string }[]): string {
  const it = scope ? instances.find((i) => i.id === scope) : undefined;
  return it ? `Showing only ${it.name ?? it.id} (${instances.length} stacks in this catalog)` : `${instances.length} stacks in this catalog`;
}
