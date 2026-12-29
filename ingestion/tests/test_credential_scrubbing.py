"""Credentials written into text (SPL, descriptions, alert settings, what people typed):
webhook URLs, authorization headers and literal tokens are masked wherever they are
kept; passwords in saved searches are reported, not rewritten; filters stay as written."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk.security import literal_secrets, scrub_text
from delvecat_ingest.health import evaluate_health
from delvecat_ingest.model import entity
from delvecat_ingest.redact import redact

SLACK = "https://hooks.slack.com/services/T0/B0/abcSECRET"
AS_OF = "2026-11-06T12:00:00Z"


def test_webhook_urls_in_spl_and_alert_settings_are_masked():
    out = redact(
        {
            "search": f'index=a | sendalert webhook param.url="{SLACK}"',
            "action.webhook.param.url": "https://hooks.slack.com/services/T0/B0/xyz",
            "teams": "https://acme.webhook.office.com/webhookb2/abc/IncomingWebhook/def",
            "discord": "https://discord.com/api/webhooks/1/tok",
            "other": "https://example.org/hook?x=1",
        }
    )
    assert out == {
        "search": 'index=a | sendalert webhook param.url="<url>"',
        "action.webhook.param.url": "<url>",
        "teams": "<url>",
        "discord": "<url>",
        "other": "https://example.org/hook?x=1",
    }


def test_authorization_headers_and_literal_tokens_are_masked():
    text = (
        'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9abc123" -H "Authorization: '
        'Splunk 9a8b7c6d5e4f3a2b1c0d" token=abcd1234efgh api_key="k3y-0123456789"'
    )
    assert redact(text) == (
        'curl -H "Authorization: Bearer <redacted>" -H "Authorization: Splunk <redacted>" '
        'token=<redacted> api_key="<redacted>"'
    )


def test_detection_filters_are_left_as_written():
    spl = (
        "index=auth password=* token=$tok$ api_key=user_key secret!=abc12345678 "
        '| eval token=md5(raw) | where apikey==other | search token="*" '
        "| `Splunk Enterprise Security` Basic Authentication password=Winter2024x"
    )
    # A literal password in a saved search is reported (below), not rewritten.
    assert redact({"search": spl}) == {"search": spl}


def test_descriptions_are_redacted_too():
    e = entity(id="i:savedSearch:s", type="savedSearch", name="s", instance="i",
               description=f"Posts to {SLACK}")  # fmt: skip
    assert e["description"] == "Posts to <url>"


def test_scrub_text_covers_splunk_sessions_webhooks_and_keeps_wildcard_filters():
    out = scrub_text(
        "password=* user=a@b.example | Authorization: Splunk 1a2b3c4d5e6f7g8h9i0j "
        "https://outlook.office.com/webhook/abc and Splunk Enterprise Security"
    )
    assert out == (
        "password=* user=<email> | Authorization: Splunk <redacted> <url> and Splunk "
        "Enterprise Security"
    )


def test_literal_secrets_are_secret_looking_values_only():
    found = literal_secrets(
        'password=* pwd="$p$" token=abc api_key=user_key password="Summer2024!" secret=x9y8z7w6v5'
    )
    assert [(w, v) for w, _, v in found] == [
        ("password", '"Summer2024!"'),
        ("secret", "x9y8z7w6v5"),
    ]


def test_adhoc_search_text_is_scrubbed():
    from delvecat_ingest.connectors.splunk.common import Ctx, Options
    from delvecat_ingest.connectors.splunk.usage import extract_adhoc_searches
    from delvecat_ingest.model import ExtractResult

    class Rows:
        def search(self, name, spl, earliest="-24h", latest="now"):
            return [{"app": "search", "provenance": "UI:Search", "runs": "3", "users": "1",
                     "last": "1793943191",
                     "search": "'| rest /services/x password=hunter2x9 | eval a=\"Bearer "
                               "abcdefgh12345678\"'"}]  # fmt: skip

    out = ExtractResult()
    extract_adhoc_searches(Ctx(Rows(), "acme", Options()), out)
    # The catalog object is masked; the in-memory row (only analysed, never written) is not.
    (obj,) = [e for e in out.entities if e["type"] == "adhocSearch"]
    assert "hunter2x9" not in obj["properties"]["search"]
    assert "abcdefgh12345678" not in obj["properties"]["search"]
    assert "hunter2x9" not in obj["name"] and "hunter2x9" not in obj["displayName"]


def test_adhoc_search_keeps_its_spl_while_literal_secrets_go():
    from delvecat_ingest.connectors.splunk.security import scrub_spl

    macro = "index=a | eval token=`get_tok` | stats count"
    sub = "| search api_key=[| inputlookup keys.csv | fields api_key]"
    call = "| eval token=coalesce(a,b)"
    tok = "| search token=$tok$ | stats count by host"
    for spl in (macro, sub, call, tok, "index=auth password=* | stats count"):
        assert scrub_spl(spl) == spl
    assert (
        scrub_spl("| rest /x token=ab12cd34ef | table a") == "| rest /x token=<redacted> | table a"
    )
    assert "Summer2024" not in scrub_spl('| eval password="Summer2024!"')
    assert scrub_spl("index=wineventlog Password: | stats count") == (
        "index=wineventlog Password: | stats count"
    )
    assert (
        scrub_spl("index=a Password: hunter2x9 | stats c")
        == "index=a Password: <redacted> | stats c"
    )


def test_adhoc_usage_is_analysed_on_the_text_as_typed():
    from delvecat_ingest.health import apply_usage

    macro = entity(id="i:macro:get_idx", type="macro", name="get_idx", instance="i", app="search",
                   sharing="global", properties={"definition": "index=web"})  # fmt: skip
    rows = [{"app": "search", "runs": 4, "lastUsed": None, "dashboard": None,
             "search": "index=a | eval token=`get_idx` | stats count"}]  # fmt: skip
    apply_usage([macro], [], rows)
    assert (macro.get("usage") or {}).get("adhocSearches") == 4


def _search(name, spl):
    return entity(id=f"i:savedSearch:{name}", type="savedSearch", name=name, instance="i",
                  properties={"search": spl})  # fmt: skip


def _checks(e):
    return {c["check"]: c for c in (e.get("health") or {}).get("checks", [])}


def test_secret_in_search_is_flagged_without_the_value():
    literal = _search("literal", 'index=a | rest /x password="Summer2024!" | table a')
    masked = _search("masked", "index=a token=abcd1234efgh")  # masked as it was built
    filters = _search("filters", "index=auth password=* token=$tok$ | stats count by user")
    evaluate_health([literal, masked, filters], AS_OF)
    found = _checks(literal)["secretInSearch"]
    assert found["status"] == "warning"
    assert "password" in found["message"] and "Summer2024" not in found["message"]
    assert "token=<redacted>" in masked["properties"]["search"]
    assert "token" in _checks(masked)["secretInSearch"]["message"]
    assert "secretInSearch" not in _checks(filters)


def test_splunk_and_basic_prose_is_left_alone():
    for text in (
        "Install Splunk DB-Connect-3.18.0 first",
        "Requires Splunk Add-on-for-Microsoft-365 v4",
        "see Splunk docs.splunk.com/Documentation/Splunk9",
        "Basic authentication-required-v2 for the API",
    ):
        assert redact(text) == text


def test_splunk_credentials_without_a_header_name_are_still_masked():
    guid = "3a8f9c2e-1b7d-4f6a-8c0e-2b4d6f8a0c2e"
    assert redact(f"send with Splunk {guid} now") == "send with Splunk <redacted> now"
    jwt = "eyJraWQiOiJzcGx1bmsuc2VjcmV0In0.eyJpc3MiOiJhZG1pbiJ9.sig"
    assert redact(f"Splunk {jwt}") == "Splunk <redacted>"
    assert redact("Splunk 7ZsVLk0_fYg3e^4l2uM4q") == "Splunk <redacted>"


def test_short_and_prefixed_credentials_are_masked():
    guid = "3a8f9c2e-1b7d-4f6a-8c0e-2b4d6f8a0c2e"
    assert redact("token=abcd1234") == "token=<redacted>"
    assert redact("Authorization: Basic dXNlcjpwYXNz") == "Authorization: Basic <redacted>"
    assert redact(f"hec_token={guid}") == "hec_token=<redacted>"
    assert redact(f"X-Splunk-Token: {guid}") == "X-Splunk-Token: <redacted>"
    # Filters stay: a wildcard, a dashboard token, a field name.
    for text in ("hec_token=$tok$ | x", "hec_token=* | stats c", "api_key=user_key | x"):
        assert redact(text) == text
