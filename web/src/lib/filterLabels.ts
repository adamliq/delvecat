/**
 * The names of the filters that recur across pages, and of their "no filter" choice, said
 * the same way on every page: "Health area" on one page and "Area" on the next, or "Every
 * stack" beside "All stacks", made readers wonder whether they filter the same thing.
 */
export const FILTER = {
  area: { label: "Health area", all: "All areas" },
  stack: { label: "Stack", all: "All stacks" },
  app: { label: "App", all: "All apps" },
  owner: { label: "Splunk owner", all: "All Splunk owners" },
  team: { label: "Owning team", all: "All teams" },
  status: { label: "Status", all: "All statuses" },
  severity: { label: "Severity", all: "All severities" },
  type: { label: "Object type", all: "All types" },
  finding: { label: "Finding", all: "All findings" },
  role: { label: "Role", all: "All roles" },
} as const;
