Sample deployment apps (in deployment-apps/) served by the dev Splunk acting as a Deployment Server
(mounted read-only at /opt/delvecat-deployment-apps; see docker-compose.yml and
deploy/seed_dev_splunk.py). `delvecat-ingest build --deployment-apps-dir` reads
the same folder to catalogue the inputs each app pushes to forwarders.

The dev Deployment Server only serves the apps its server classes name (acme_all_outputs,
acme_linux_inputs, acme_web_inputs: see seed_dev_splunk.py). The others (acme_hf_outputs,
TA-acme-cmdb, acme_syslog_inputs, acme_linux_scripts, acme_eu_deploymentclient) are for the
demo catalogue only: its recorded Deployment Server (ingestion/tests/fixtures/splunk-9.4-dev)
puts them in classes for heavy forwarders, Linux hosts and EU forwarders. The demo's second-tier EU deployment
server keeps its own folder in ingestion/tests/fixtures/ds-eu-sample/deployment-apps.

acme_syslog_inputs reads the files rsyslog writes on the heavy forwarders, one folder per
sending device, as the demo's sample rsyslog configurations
(ingestion/tests/fixtures/rsyslog-samples) lay them out: the firewall folder with the right
host_segment, the router folder with one that names the wrong folder, and the legacy
Network1 folder. The other folders those configurations write are left unmonitored, so the
demo shows files no input reads and an input that gives the wrong host, beside what the
samples themselves give: a shadowed rule, loose regexes, a file named from the message and
open file modes. The samples have no missing template, unknown filter or rule without a stop,
so those three checks do not show in the demo.
