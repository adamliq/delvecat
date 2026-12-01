/**
 * Above a number of visible objects the graph stops being readable, so objects of one type
 * within one area are drawn as one cluster ("18 dashboards") until the graph is back under
 * it: the largest groups first, never an object that matters to the view (the start, the
 * selected one, one expanded, highlighted or on a path), and never a group of fewer than
 * ``minGroup``. A cluster opens on request. Pure.
 */
export interface ClusterItem { id: string; stage: string; type: string; keep?: boolean }

export const CLUSTER_ABOVE = 150;

/** Which cluster each clustered object is in (``stage|type``); open clusters are left alone. */
export function clusterOf(items: ClusterItem[], open: Set<string>, limit = CLUSTER_ABOVE, minGroup = 4): Map<string, string> {
  const out = new Map<string, string>();
  if (items.length <= limit) return out;
  const groups = new Map<string, string[]>();
  for (const it of items) {
    if (it.keep) continue;
    const key = `${it.stage}|${it.type}`;
    if (open.has(key)) continue;
    const g = groups.get(key);
    if (g) g.push(it.id); else groups.set(key, [it.id]);
  }
  let count = items.length;
  for (const [key, ids] of [...groups].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
    if (count <= limit) break;
    if (ids.length < minGroup) break;
    for (const id of ids) out.set(id, key);
    count -= ids.length - 1;
  }
  return out;
}
