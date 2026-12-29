.PHONY: install demo dev test lint build types annotations perf splunk-app splunk-app-lib

# Repository that holds annotations/, used for "suggest an edit" links in the demo.
ANNOTATION_REPO ?= https://github.com/adamliq/delvecat

install:
	cd ingestion && uv sync
	cd web && npm install

# The demo is a multi-instance catalog: each instance is built on its own, then merged.
ANNOTATION_BRANCH ?= main
REDACT ?=                # e.g. REDACT="--redact-profile public" for public hosting
PARTS = ../web/.demo-parts
FIXTURE = tests/fixtures/splunk-9.4-dev
# Sample rsyslog configurations, read as a heavy forwarder's (a syslog server that the
# deployment server's acme_syslog_inputs app reaches), in a build of its rsyslog files alone.
RSYSLOG = tests/fixtures/rsyslog-samples
INGEST = cd ingestion && uv run delvecat-ingest
VARIANTS = cd ingestion && uv run python tools/demo_variants.py
OTHER_PARTS = $(PARTS)/staging.json $(PARTS)/deployment-server.json $(PARTS)/deployment-server-eu.json \
	$(PARTS)/syslog.json $(PARTS)/soar.json $(PARTS)/uba.json $(PARTS)/cloud.json

demo:  ## build the demo catalog (search heads + Deployment Server + SOAR + UBA, merged, with history)
	rm -rf web/.demo-parts && mkdir -p web/.demo-parts
	$(INGEST) build --fixtures $(FIXTURE) --instance acme --instance-name "Acme search head" \
		--fields --max-field-sourcetypes 10 --products dbConnect,stream,enterpriseSecurity,soar,exposureAnalytics,splunkbase \
		--strict --out $(PARTS)/search-head.json
	# Made-up search time and workload pools, so Data size, Search cost has figures to show.
	$(VARIANTS) costs $(PARTS)/search-head.json $(PARTS)/search-head.json
	$(INGEST) build --fixtures $(FIXTURE) --instance acme-ds --instance-name "Acme deployment server" \
		--only serverInfo,apps --no-usage --products deploymentServer \
		--deployment-apps-dir ../deploy/deployment-apps --strict --out $(PARTS)/deployment-server.json
	# A second-tier deployment server: a deployment client of acme-ds, passing its apps on.
	$(INGEST) build --fixtures tests/fixtures/ds-eu-sample --instance acme-ds-eu \
		--instance-name "Acme EU deployment server" --only serverInfo --no-usage --products deploymentServer \
		--deployment-apps-dir tests/fixtures/ds-eu-sample/deployment-apps --strict --out $(PARTS)/deployment-server-eu.json
	$(INGEST) build --instance hf-acme-01 --instance-name "Acme heavy forwarder 01" --server-name hf-acme-01 \
		--rsyslog-config $(RSYSLOG)/template2.conf=/etc/rsyslog.d/remote.conf \
		--rsyslog-config $(RSYSLOG)/template1.conf=/etc/rsyslog.d/legacy.conf \
		--strict --out $(PARTS)/syslog.json
	$(INGEST) build --instance soar --soar-fixtures tests/fixtures/soar-sample --out $(PARTS)/soar.json
	$(INGEST) build --instance uba --ueba-fixtures tests/fixtures/ueba-sample --out $(PARTS)/uba.json
	$(INGEST) build --fixtures $(FIXTURE) --instance acme-cloud --instance-name "Acme Splunk Cloud stack" --kind splunkCloud \
		--only indexes --no-usage --acs-stack acme-cloud --acs-fixtures tests/fixtures/acs-sample --strict --out $(PARTS)/cloud.json
	$(INGEST) build --fixtures $(FIXTURE) --instance acme-stg --instance-name "Acme staging search head" \
		--products dbConnect,stream,enterpriseSecurity,soar,exposureAnalytics,splunkbase --strict --out $(PARTS)/staging.json
	$(VARIANTS) staging $(PARTS)/staging.json $(PARTS)/staging.json
	# The search head a week before, so Changes has something to show. (A public catalog
	# lists what changed, not how, and keeps no earlier history: see redaction.py.)
	$(VARIANTS) earlier $(PARTS)/search-head.json $(PARTS)/sh-7d.json --days 7
	# The deployment server a week before too (Changes, Platform: clients upgraded and moved).
	$(VARIANTS) earlier-ds $(PARTS)/deployment-server.json $(PARTS)/ds-7d.json --days 7
	$(INGEST) merge $(PARTS)/sh-7d.json $(subst $(PARTS)/deployment-server.json,$(PARTS)/ds-7d.json,$(OTHER_PARTS)) $(REDACT) \
		--generated-at `uv run -q python tools/demo_variants.py when $(PARTS)/search-head.json --days 7` --out $(PARTS)/merged-7d.json
	$(INGEST) merge $(PARTS)/search-head.json $(OTHER_PARTS) --previous $(PARTS)/merged-7d.json \
		--annotations ../annotations --annotation-repo $(ANNOTATION_REPO) \
		--annotation-branch $(ANNOTATION_BRANCH) --strict $(REDACT) --shard --out ../web/public/catalog
	# Made-up Ingest Processor pipeline details, read by the page as if imported on the Build page.
	cp ingestion/tests/fixtures/dm-pipeline-details.json web/public/catalog/ingest-pipelines.json
	# Made-up Azure diagnostic settings (names only, no keys), read as if imported on the Build page.
	cp ingestion/tests/fixtures/azure-diagnostics.json web/public/catalog/azure-diagnostics.json
	# Made-up Splunk Cloud IP allow list entries and their descriptions, read as if imported on the Build page.
	cp ingestion/tests/fixtures/ip-allowlists.csv web/public/catalog/ip-allowlists.csv
	cp ingestion/tests/fixtures/ip-allowlist-descriptions.csv web/public/catalog/ip-allowlist-descriptions.csv

dev: demo
	cd web && npm run dev

annotations:  ## validate annotations/ against the demo bundle
	cd ingestion && uv run delvecat-ingest lint-annotations ../annotations --bundle ../web/public/catalog

types:
	cd web && npm run gen:types

lint:
	cd ingestion && uv run ruff check . && uv run ruff format --check .
	cd web && npm run typecheck

test: lint
	cd ingestion && uv run pytest -q
	cd web && npm test

build: demo
	cd web && npm run build

SCALE ?= 1.0
perf:  ## time every page against a synthetic catalog (SCALE=1.0 is ~100k objects; needs Playwright)
	cd ingestion && uv run delvecat-ingest synth --scale $(SCALE) --out ../web/.large --shard
	cd web && npm run build && rm -rf dist/large && cp -r .large dist/large
	cd web && (npx vite preview --port 4173 --strictPort >/dev/null 2>&1 & echo $$! > .preview.pid) && sleep 3 && \
		node scripts/perf.cjs http://localhost:4173 .large large/catalog.json; kill `cat .preview.pid`; rm -f .preview.pid

# The Splunk app (splunk-app/delvecat): the web app built for Splunk Web, packaged for
# "Install app from file" or Splunk Cloud (ACS), each as .tgz and .spl (the same archive).
# Two packages: dist/delvecat-<v>.tgz uses
# Splunk's page template (Splunk 10.4+ and Splunk Cloud); dist/delvecat-<v>-legacy.tgz
# brings its own (Splunk 9.x to 10.3), from the overlay in splunk-app/legacy.
APP_VERSION = $(shell sed -n 's/^version = //p' splunk-app/delvecat/default/app.conf | head -1)
# app.conf [install] build, stamped into each package: Splunk Web puts it in the URLs of
# the app's files, so a new number makes browsers fetch the new page after an upgrade
# (with the same number they keep showing the old one). The commit time (seconds) rises
# with every commit and works in shallow CI checkouts.
APP_BUILD_NUMBER ?= $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
APP_BUILD = splunk-app/delvecat/appserver/static/build
APP_STAGE = dist/stage
# No __pycache__ folders either (Python makes them when the tests import bin/*.py).
APP_TAR = COPYFILE_DISABLE=1 tar --exclude='local' --exclude='local.meta' --exclude='*.pyc' \
	--exclude='__pycache__' --exclude='.DS_Store' --owner=0 --group=0 --mode='u+rwX,go+rX,go-w' -czf
APP_LIB = splunk-app/delvecat/bin/lib
# Splunk 10.4+ and Splunk Cloud run the command on Python 3.13 with the current SDK;
# the legacy package (Splunk 9.x to 10.3) on Python 3.9, with the last SDK for it.
SDK = splunk-sdk==3.0.1
SDK_LEGACY = splunk-sdk==2.1.1
define vendor  # $(1) target dir, $(2) Python version, $(3) SDK requirement
	rm -rf $(1) && mkdir -p $(1)
	cd ingestion && uv pip install --quiet --target $(abspath $(1)) --python-version $(2) \
		--python-platform linux -r ../splunk-app/requirements.txt "$(3)"
	# PyYAML falls back to pure Python without its compiled part; no scripts, no caches.
	find $(1) -name '*.so' -delete
	rm -rf $(1)/bin $(1)/_yaml
	cp -r ingestion/src/delvecat_ingest $(1)/delvecat_ingest
	# Not the tools that make test data (a synthetic catalog, the parts list from the
	# fixtures), and not the libraries' own tests.
	rm -f $(1)/delvecat_ingest/synth.py $(1)/delvecat_ingest/parts_manifest.py
	# Nor the SDK's AI agent module (LLM tools); Delvecat never imports it.
	rm -rf $(1)/splunklib/ai
	find $(1) -name __pycache__ -prune -exec rm -rf {} +
	find $(1) -type d \( -name tests -o -name test \) -prune -exec rm -rf {} +
endef
splunk-app-lib:  ## the Python packages | delvecatbuild needs (pure Python)
	$(call vendor,$(APP_LIB),3.13,$(SDK))

splunk-app: splunk-app-lib
	cd web && npx tsc -b && npx vite build --mode splunk
	rm -f $(APP_BUILD)/index.html
	cp -r web/public/reference $(APP_BUILD)/reference
	rm -rf $(APP_STAGE) && mkdir -p $(APP_STAGE)/main $(APP_STAGE)/legacy
	cp -r splunk-app/delvecat $(APP_STAGE)/main/delvecat
	sed -i 's/^build = .*/build = $(APP_BUILD_NUMBER)/' $(APP_STAGE)/main/delvecat/default/app.conf
	grep -q '^build = $(APP_BUILD_NUMBER)$$' $(APP_STAGE)/main/delvecat/default/app.conf
	$(APP_TAR) dist/delvecat-$(APP_VERSION).tgz -C $(APP_STAGE)/main delvecat
	cp -r $(APP_STAGE)/main/delvecat $(APP_STAGE)/legacy/delvecat
	cp -r splunk-app/legacy/. $(APP_STAGE)/legacy/delvecat/
	$(call vendor,$(APP_STAGE)/legacy/delvecat/bin/lib,3.9,$(SDK_LEGACY))
	$(APP_TAR) dist/delvecat-$(APP_VERSION)-legacy.tgz -C $(APP_STAGE)/legacy delvecat
	rm -rf $(APP_STAGE)
	# The same archives as .spl, Splunk's own extension for app packages.
	cp dist/delvecat-$(APP_VERSION).tgz dist/delvecat-$(APP_VERSION).spl
	cp dist/delvecat-$(APP_VERSION)-legacy.tgz dist/delvecat-$(APP_VERSION)-legacy.spl
	# No demo catalog, test fixtures or anything made from them.
	python3 -I ingestion/tools/check_package.py dist/delvecat-$(APP_VERSION).tgz dist/delvecat-$(APP_VERSION)-legacy.tgz
	# Every bin/*.py imports with only the Python packages its package ships, on the Python
	# that package asks for (uv fetches it when it is not installed).
	cd ingestion && uv run --no-project --python 3.13 python -I tools/smoke_package.py ../dist/delvecat-$(APP_VERSION).tgz
	cd ingestion && uv run --no-project --python 3.9 python -I tools/smoke_package.py ../dist/delvecat-$(APP_VERSION)-legacy.tgz
	@ls -1 dist/delvecat-$(APP_VERSION)*.tgz dist/delvecat-$(APP_VERSION)*.spl
