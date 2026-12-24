import json
from pathlib import Path

from delvecat_ingest.connectors.splunk import ai_assistant
from delvecat_ingest.connectors.splunk.ai_assistant import extract_ai_assistant, settings
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
SAMPLE = json.loads(
    (FIXTURE / "servicesNS" / "-" / "Splunk_AI_Assistant_Cloud" / "config.json").read_text()
)


def run(transport):
    out = ExtractResult()
    n = extract_ai_assistant(Ctx(transport, "acme", Options()), out)
    return n, out


def test_reads_the_settings_and_links_its_context_sources():
    n, out = run(FixtureTransport(FIXTURE))
    assert n == 1
    (e,) = out.entities
    assert e["type"] == "aiAssistant" and e["app"] == "Splunk_AI_Assistant_Cloud"
    p = e["properties"]
    assert p["serviceVersion"] == "v2.4.3" and p["appVersion"] == "2.4.1"
    assert p["customizationEnabled"] is True and p["externalLlmAvailable"] is False
    assert p["orchestratorEnabled"] is True and p["mcpToolEnabled"] is False
    assert p["lastUpdated"] == "2026-12-17T06:18:30.954Z"
    assert p["contextSchedules"] == {"search_logs": None}
    assert {
        "kind": "saved search",
        "name": "Splunk AI Assistant - Search Logs",
        "enabled": False,
    } in p["contextSources"]
    assert len(p["contextSources"]) == 4
    targets = {(r.target.type, r.target.name) for r in out.refs}
    assert ("savedSearch", "Splunk AI Assistant - Search Logs") in targets
    assert ("input", "saia_field_summary://default") in targets


class _Fixed:
    def __init__(self, body):
        self.body = body

    def get(self, path, params=None):
        assert path == ai_assistant.CONFIG
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def test_not_installed_is_skipped_by_the_runner():
    try:
        run(_Fixed(EndpointNotFound("x")))
    except EndpointNotFound:
        pass  # run_extractors reports the part skipped
    else:
        raise AssertionError("expected EndpointNotFound")


def test_keeps_only_known_settings_and_safe_values():
    body = json.loads(json.dumps(SAMPLE))
    root = body["metadata_refresh"]
    root["api_key"] = "sk-123"
    root["endpoint_url"] = "https://llm.example.com"
    root["last_updated"] = "yesterday <script>"
    root["mcp_tool_enabled"] = "yes"
    custom = root["feature_settings"]["customization"]
    custom["token"] = "abc"
    custom["context_source_states"]["saved_searches"].update(
        {"alice@example.com search": True, "Api Token feed": True, "x\u202e": True, "ok": "true"}
    )
    custom["context_source_schedules"].update(
        {"a": "*/15 * * * *", "b": 3600, "c": "rm -rf /", "d": {"x": 1}, "e": True}
    )
    root["version_info"]["versions"]["Service"] = "v2 http://x"
    s = settings(body)
    names = {c["name"] for c in s["contextSources"]}
    assert "Splunk AI Assistant - Search Logs" in names
    assert not names & {"alice@example.com search", "Api Token feed", "x\u202e", "ok"}
    assert s["contextSchedules"] == {"search_logs": None, "a": "*/15 * * * *", "b": "3600"}
    assert s["lastUpdated"] is None and s["mcpToolEnabled"] is None
    assert s["serviceVersion"] is None and s["appVersion"] == "2.4.1"
    text = json.dumps(s)
    assert "sk-123" not in text and "llm.example.com" not in text and "abc" not in text


def test_not_a_config_response():
    for body in (None, [], "x", {}, {"metadata_refresh": "x"}, {"entry": []}):
        assert settings(body) is None
    assert run(_Fixed({"entry": []}))[0] == 0


def test_many_sources_are_capped():
    body = {
        "metadata_refresh": {
            "feature_settings": {
                "customization": {
                    "context_source_states": {
                        "modular_inputs": {f"in{i}/default": True for i in range(5000)}
                    }
                }
            }
        }
    }
    assert len(settings(body)["contextSources"]) == 200
