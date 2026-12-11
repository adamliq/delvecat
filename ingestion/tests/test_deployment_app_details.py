"""What a deployment app on disk tells about itself beyond its inputs and outputs: app.conf,
app.manifest, its files, and its own deploymentclient, limits, props and transforms. Emails
and setting values that can be secrets are never kept."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.bundle import assemble, validate
from delvecat_ingest.connectors import deployment_server
from delvecat_ingest.transport import FixtureTransport

RECORDED = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
APP = "acme_linux_inputs"  # deployed to uf-linux-01 by the recorded server classes


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def make_apps(root: Path) -> None:
    app = root / APP
    write(
        app / "default" / "app.conf",
        "[launcher]\nversion = 2.3.0\ndescription = Standard Linux host inputs.\n"
        "author = Jo Admin <jo.admin@example.com>\n\n[package]\nid = Splunk_TA_nix\n"
        "check_for_updates = false\n\n[install]\nstate = disabled\nbuild = 17\n"
        "is_configured = true\n\n[ui]\nis_visible = false\nlabel = Linux inputs\n\n"
        "[triggers]\nreload.inputs = simple\n",
    )
    write(app / "local" / "app.conf", "[install]\nstate = enabled\n")
    write(
        app / "default" / "inputs.conf",
        "[script://./bin/cpu.sh]\ninterval = 60\nindex = os\n\n"
        "[script://./bin/gone.sh]\ninterval = 60\nindex = os\n",
    )
    write(app / "bin" / "cpu.sh", "#!/bin/sh\n")
    write(app / "lookups" / "hosts.csv", "host\n")
    write(app / "README.md", "# Linux inputs\n")
    write(
        app / "default" / "props.conf",
        "[linux:audit]\nEVENT_BREAKER_ENABLE = true\nEVENT_BREAKER = ([\\r\\n]+)\n\n"
        "[source::/var/log/messages]\nTRANSFORMS-x = drop_debug\n",
    )
    write(app / "default" / "transforms.conf", "[drop_debug]\nREGEX = DEBUG\nDEST_KEY = queue\n")
    write(app / "local" / "limits.conf", "[thruput]\nmaxKBps = 512\n")
    write(
        app / "default" / "deploymentclient.conf",
        "[deployment-client]\nphoneHomeIntervalInSecs = 300\n\n"
        "[target-broker:deploymentServer]\ntargetUri = ds-emea.example.com:8089\n",
    )
    write(app / "default" / "server.conf", "[sslConfig]\nsslPassword = do-not-keep\n")
    write(
        app / "app.manifest",
        json.dumps(
            {
                "schemaVersion": "2.0.0",
                "info": {
                    "title": "Linux inputs",
                    "id": {"group": None, "name": "Splunk_TA_nix", "version": "2.3.0"},
                    "author": [
                        {"name": "Jo Admin", "email": "jo.admin@example.com", "company": "Acme"}
                    ],
                    "license": {"name": "Apache-2.0", "text": "LICENSE", "uri": ""},
                    "releaseDate": "2026-10-01",
                    "description": "Linux host inputs.",
                },
                "dependencies": {"Splunk_SA_CIM": {"version": ">=5.0.0", "package": "x"}},
                "platformRequirements": {"splunk": {"Enterprise": "*"}},
                "supportedDeployments": ["_standalone", "_distributed"],
                "targetWorkloads": ["_search_heads"],
            }
        ),
    )
    for other in ("acme_all_outputs", "acme_web_inputs"):
        write(root / other / "default" / "app.conf", "[launcher]\nversion = 1.0.0\n")
    write(
        root / "acme_all_outputs" / "default" / "outputs.conf",
        "[tcpout]\ndefaultGroup = idx\nindexAndForward = true\n\n"
        "[tcpout:idx]\nserver = idx1.example.com:9997\n",
    )


def built(tmp_path):
    make_apps(tmp_path)
    out = deployment_server.extract(FixtureTransport(RECORDED), "dev", tmp_path)
    b = assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}], out)
    return b, {e["id"]: e for e in b["entities"]}


def test_details_from_app_conf_manifest_and_files(tmp_path):
    b, by_id = built(tmp_path)
    assert validate(b) == []
    app = by_id[f"dev:deploymentApp:{APP}"]
    p = app["properties"]
    assert app["displayName"] == "Linux inputs"
    assert app["description"] == "Standard Linux host inputs."
    assert p["author"] == "Jo Admin"  # the email is not kept
    assert p["packageId"] == "Splunk_TA_nix" and p["build"] == "17"
    assert p["installState"] == "enabled"  # local/app.conf over default
    assert p["isConfigured"] is True and p["visible"] is False
    assert p["reloadTriggers"] == {"inputs": "simple"}
    assert p["confFiles"] == [
        "app", "deploymentclient", "inputs", "limits", "props", "server", "transforms",
    ]  # fmt: skip
    assert p["localConfFiles"] == ["app", "limits"]
    assert p["scripts"] == ["cpu.sh"] and p["lookupFiles"] == ["hosts.csv"]
    assert p["hasReadme"] is True
    assert p["redirectsClientsTo"] == "ds-emea.example.com:8089"
    assert p["phoneHomeIntervalSecs"] == 300 and p["maxKBps"] == 512
    assert p["parsesSourcetypes"] == ["linux:audit", "source::/var/log/messages"]
    assert p["eventBreakers"] == ["linux:audit"]
    assert p["transforms"] == ["drop_debug"]
    m = p["manifest"]
    assert m["authors"] == ["Jo Admin"] and m["license"] == "Apache-2.0"
    assert m["dependencies"] == {"Splunk_SA_CIM": ">=5.0.0"}
    assert m["targetWorkloads"] == ["_search_heads"] and m["splunk"] == {"Enterprise": "*"}
    # Nothing that can be a secret or an email anywhere in the app's object.
    text = json.dumps(app)
    assert "do-not-keep" not in text and "@" not in text and "Acme" not in text


def test_missing_script_and_an_app_not_meant_for_forwarders(tmp_path):
    _, by_id = built(tmp_path)
    gone = by_id[f"dev:input:{APP}:script://./bin/gone.sh"]
    assert gone["properties"]["scriptMissing"] == "bin/gone.sh"
    assert "scriptMissing" in {c["check"] for c in gone["health"]["checks"]}
    there = by_id[f"dev:input:{APP}:script://./bin/cpu.sh"]
    assert "scriptMissing" not in there["properties"]
    app = by_id[f"dev:deploymentApp:{APP}"]
    found = {c["check"]: c["message"] for c in app["health"]["checks"]}
    assert "_search_heads, not forwarders" in found["deploymentAppWorkload"]


def test_no_email_keeps_names():
    assert deployment_server._no_email("Jo Admin <jo@example.com>") == "Jo Admin"
    assert deployment_server._no_email("jo@example.com") is None
    assert deployment_server._no_email("Splunk Inc.") == "Splunk Inc."


def test_a_bad_manifest_is_noted_not_fatal(tmp_path):
    write(tmp_path / "a" / "app.manifest", "{not json")
    assert deployment_server._manifest_details(tmp_path / "a") == {"manifestUnreadable": True}


def test_public_catalogs_hide_authors_and_the_other_server(tmp_path):
    from delvecat_ingest.redaction import load_profile, redact_bundle

    b, _ = built(tmp_path)
    redact_bundle(b, load_profile("public"), salt="s")
    [p] = [
        e["properties"]
        for e in b["entities"]
        if e["type"] == "deploymentApp" and "author" in (e.get("properties") or {})
    ]
    assert p["author"] != "Jo Admin" and p["manifest"]["authors"] != ["Jo Admin"]
    assert "redirectsClientsTo" not in p


def test_whether_clients_index_what_they_forward(tmp_path):
    _, by_id = built(tmp_path)
    outputs = by_id["dev:deploymentApp:acme_all_outputs"]["properties"]
    assert outputs["forwarding"] == {"indexAndForward": True, "indexesLocally": True}
    assert "forwarding" not in by_id[f"dev:deploymentApp:{APP}"]["properties"]
