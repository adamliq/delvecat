import { useCatalog } from "../lib/CatalogContext";
import { toggleFollow, useFollowed } from "../lib/follow";

/** Follow or stop following an object, a domain or a data product (kept in this browser):
 * Home's Followed panel then shows what changed for it since you last looked. */
export function FollowButton({ id, what }: { id: string; what: string }) {
  const { catalog } = useCatalog();
  const followed = useFollowed().includes(id);
  return (
    <button type="button" className="btn btn-small follow-btn" aria-pressed={followed}
      title={followed ? `Stop following this ${what}` : `Follow this ${what}: Home shows what changed for it since you last looked (kept in this browser)`}
      onClick={() => toggleFollow(id, catalog)}>
      {followed ? "Following" : "Follow"}
    </button>
  );
}
