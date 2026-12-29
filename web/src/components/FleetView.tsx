/**
 * The Deployment page's Fleet tab: server classes that match no client, clients in no class,
 * machines two deployment servers list, forwarders no deployment server built here manages,
 * and each deployment server's client count. The model is lib/fleetHygiene.
 */
import { Link } from "react-router-dom";
import { CopyButton } from "./CopyButton";
import { DataTable } from "./DataTable";
import type { Catalog } from "../lib/catalog";
import { fleetFlags, PHONE_HOME_SPL } from "../lib/fleetHygiene";
import { serverLabel } from "../lib/deploymentViews";
import { entityPath } from "../lib/routes";
import { plural, prop } from "../lib/labels";

const serverLink = (key: string, name: string) => <Link to={`/servers?sel=${encodeURIComponent(key)}`}>{name}</Link>;
const Info = () => <span className="status-label status-unknown">Info</span>;
const Warn = () => <span className="status-label status-warning">! Warning</span>;

export function FleetView({ catalog }: { catalog: Catalog }) {
  const f = fleetFlags(catalog);
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  return (
    <div className="fleet-view">
      <h2 className="visually-hidden">Fleet</h2>
      <p className="muted small">
        What drifts in a forwarder fleet after renames and moves. Warnings are health findings too; the rest is for
        information: a forwarder can be managed by a deployment server that was not built here, or by another tool.
      </p>
      <ul className="chips fleet-summary" aria-label="Fleet at a glance">
        <li className={f.emptyClasses.length ? "chip chip-warn" : "chip"}>{plural(f.emptyClasses.length, "server class", "server classes")} matching no client</li>
        <li className="chip">{plural(f.unclassed.length, "client")} in no server class</li>
        <li className="chip">{plural(f.dualManaged.length, "machine")} on two deployment servers</li>
        <li className="chip">{plural(f.unmanaged.length, "forwarder")} no deployment server here manages</li>
        <li className={f.overloaded.length ? "chip chip-warn" : "chip"}>{plural(f.overloaded.length, "deployment server")} over {f.maxClients.toLocaleString()} clients</li>
      </ul>

      <section>
        <h3>Server classes that match no client <span className="muted">({f.emptyClasses.length})</span></h3>
        <DataTable rows={f.emptyClasses} rowKey={(r) => r.cls.id} csvName="delvecat-fleet-empty-classes.csv" limit={100}
          empty="Every server class matches at least one client (where the clients were read)."
          columns={[
            { label: "Flag", value: () => "Warning", render: () => <Warn /> },
            { label: "Server class", value: (r) => r.cls.name, render: (r) => <Link to={entityPath(r.cls.id)}>{r.cls.name}</Link> },
            { label: "Deployment server", value: (r) => serverLabel(r.server) },
            { label: "Allow list", value: (r) => (prop<string[]>(r.cls, "whitelist") ?? []).join(", ") },
            { label: "Deny list", value: (r) => (prop<string[]>(r.cls, "blacklist") ?? []).join(", ") },
          ]} />
      </section>

      <section>
        <h3>Clients in no server class <span className="muted">({f.unclassed.length})</span></h3>
        <DataTable rows={f.unclassed} rowKey={(c) => c.id} csvName="delvecat-fleet-unclassed.csv" limit={100}
          empty="Every client is in a server class."
          columns={[
            { label: "Flag", value: () => "Info", render: () => <Info /> },
            { label: "Client", value: (c) => c.displayName ?? prop<string>(c, "hostname") ?? c.name, render: (c) => <Link to={entityPath(c.id)}>{c.displayName ?? prop<string>(c, "hostname") ?? c.name}</Link> },
            { label: "Deployment server", value: (c) => stackName(c.instance) },
            { label: "Version", value: (c) => prop<string>(c, "splunkVersion") ?? "" },
          ]} />
        <p className="muted small">It phones home but gets no app: a class that should match it was renamed, or it is new.</p>
      </section>

      <section>
        <h3>Machines on two deployment servers <span className="muted">({f.dualManaged.length})</span></h3>
        <DataTable rows={f.dualManaged} rowKey={(d) => d.row.key} csvName="delvecat-fleet-two-servers.csv" limit={100}
          empty="No machine is listed by two deployment servers."
          columns={[
            { label: "Flag", value: () => "Info", render: () => <Info /> },
            { label: "Machine", value: (d) => d.row.name, render: (d) => serverLink(d.row.key, d.row.name) },
            { label: "Listed by", value: (d) => d.managers.map((m) => m.name).join(", ") },
            { label: "Server classes", value: (d) => d.row.serverClasses.join(", ") },
          ]} />
        <p className="muted small">A client phones one deployment server: the other entry is usually left from before it moved (it ages out), or two servers each take it in turn when its deploymentclient.conf changes.</p>
      </section>

      <section>
        <h3>Forwarders no deployment server here manages <span className="muted">({f.unmanaged.length})</span></h3>
        <DataTable rows={f.unmanaged} rowKey={(r) => r.key} csvName="delvecat-fleet-unmanaged.csv" limit={100}
          empty="Every forwarder seen sending is a client of a deployment server built here."
          columns={[
            { label: "Flag", value: () => "Info", render: () => <Info /> },
            { label: "Forwarder", value: (r) => r.name, render: (r) => serverLink(r.key, r.name) },
            { label: "Roles", value: (r) => r.roles.join(", ") },
            { label: "Version", value: (r) => r.version ?? "" },
            { label: "Seen by", value: (r) => r.stacks.map(stackName).join(", ") },
          ]} />
        <p className="muted small">Seen sending (the receiving stacks&apos; tcpin connections), and no deployment server built here lists it. It may be managed by a deployment server not built here, or by another tool (Ansible, Puppet, an image).</p>
      </section>

      <section>
        <h3>Clients per deployment server</h3>
        <DataTable rows={f.load} rowKey={(l) => l.server.id} csvName="delvecat-fleet-load.csv" limit={100}
          columns={[
            { label: "Flag", value: (l) => (l.over ? "Warning" : ""), render: (l) => (l.over ? <Warn /> : null) },
            { label: "Deployment server", value: (l) => serverLabel(l.server) },
            { label: "Tier", value: (l) => l.server.tier ?? "" },
            { label: "Clients", value: (l) => l.clients, className: "num" },
          ]} />
        <p className="muted small">
          Warning above {f.maxClients.toLocaleString()} clients on one server (the health threshold <em>Clients on one deployment server over</em>). The
          phone-home interval each client uses is set on the client and not readable here, so the load is a count. For the real rate, run this on the
          deployment server (its own _internal; counts only): <code>{PHONE_HOME_SPL}</code> <CopyButton text={PHONE_HOME_SPL} label="Copy SPL" />
        </p>
      </section>
    </div>
  );
}
