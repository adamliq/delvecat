Sample deployment apps (in deployment-apps/) served by the dev Splunk acting as a Deployment Server
(mounted read-only at /opt/delvecat-deployment-apps; see docker-compose.yml and
deploy/seed_dev_splunk.py). `delvecat-ingest build --deployment-apps-dir` reads
the same folder to catalogue the inputs each app pushes to forwarders.

The dev Deployment Server only serves the apps its server classes name (acme_all_outputs,
acme_linux_inputs, acme_web_inputs: see seed_dev_splunk.py). The others (acme_hf_outputs,
TA-acme-cmdb, acme_linux_scripts, acme_eu_deploymentclient) are for the demo catalogue only:
its recorded Deployment Server (ingestion/tests/fixtures/splunk-9.4-dev) puts them in classes
for heavy forwarders, Linux hosts and EU forwarders. The demo's second-tier EU deployment
server keeps its own folder in ingestion/tests/fixtures/ds-eu-sample/deployment-apps.
