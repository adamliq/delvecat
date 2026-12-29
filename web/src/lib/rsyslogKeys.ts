/** Settings the panels show, left out of the page's list of other settings (by type: other
 * types use some of the same names). */
const OWN_KEYS: Record<string, ReadonlySet<string>> = {
  rsyslogConfig: new Set(["listeners", "globals", "globalLines", "rulesets", "templates", "rules", "lint", "notes", "includes", "unparsedLines", "legacyModes"]),
  rsyslogDestination: new Set(["key", "config", "kind", "template", "pathTemplate", "pathParts", "globPath", "directory", "hostProperty", "hostSegment", "rules", "catchAll", "remote", "templateMissing", "lint", "notes", "protocol", "target", "port"]),
};
export const rsyslogOwnKeys = (type: string): ReadonlySet<string> | undefined => OWN_KEYS[type];
