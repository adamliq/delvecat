/** Stacks whose build read an rsyslog configuration: they run on a syslog server. The Servers
 *  page shows the role Syslog server; Browse filters by the server role syslog_server. */
export function syslogServerStacks(catalog: { ofType(t: "rsyslogConfig"): { instance: string }[] }): Set<string> {
  const out = new Set<string>();
  for (const e of catalog.ofType("rsyslogConfig")) if (e.instance) out.add(e.instance);
  return out;
}

/** Splunk's server roles of each stack, with syslog_server added where it read rsyslog files. */
export function stackServerRoles(
  instances: { id: string; roles?: string[] }[],
  catalog: { ofType(t: "rsyslogConfig"): { instance: string }[] },
): Map<string, string[]> {
  const roles = new Map(instances.map((i) => [i.id, i.roles ?? []]));
  for (const id of syslogServerStacks(catalog)) {
    const own = roles.get(id);
    if (own && !own.includes("syslog_server")) roles.set(id, [...own, "syslog_server"]);
  }
  return roles;
}
