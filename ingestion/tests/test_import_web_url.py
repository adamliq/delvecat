"""An imported catalog's instance webUrl is the address of every viewer's "Open in Splunk"
links: one that is no http(s) URL is left out on import, and the import says so."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle
from delvecat_ingest.transfer import drop_unsafe_web_urls, import_catalog, safe_web_url
from delvecat_ingest.transport import FixtureTransport

from .test_publish import FakeKV, read_back, transport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


@pytest.mark.parametrize(
    "url", ["https://sh.example.com", "http://10.1.2.3:8000/en-US", "https://sh/a?b=c#d"]
)
def test_web_addresses_are_kept(url):
    assert safe_web_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "data:text/html,x",
        "//evil.example",
        "https://",
        "ftp://x/y",
        "https://a b.example",
        "https://x.example/" + "a" * 2001,
        "https://x.example/" + chr(10),
        "https://x.example/" + chr(127),
        42,
        None,
        "",
    ],  # fmt: skip
)
def test_other_values_are_not(url):
    assert not safe_web_url(url)


def test_an_import_leaves_out_an_unsafe_web_url_and_says_so():
    here = build_here(FixtureTransport(FIXTURE), "here", "This stack")
    other = build_here(FixtureTransport(FIXTURE), "other", "Other stack")
    other["instances"][0]["webUrl"] = "javascript:alert(document.cookie)"
    kv = FakeKV()
    publish_bundle(here, transport(kv), log=lambda _m: None)
    summary = import_catalog(transport(kv), other, "combine", "alice", "file other.json")
    back = read_back(kv)
    inst = next(i for i in back["instances"] if i["id"] == "other")
    assert "webUrl" not in inst
    assert any("Other stack" in n and "web address" in n for n in summary["leftOut"])


def test_a_good_web_url_is_kept_and_nothing_is_said():
    bundle = {"instances": [{"id": "a", "name": "A", "webUrl": "https://a.example:8000"}]}
    kept = copy.deepcopy(bundle)
    assert drop_unsafe_web_urls(bundle) == [] and bundle == kept


def test_a_copy_from_the_index_loses_an_unsafe_web_url_with_a_note():
    from datetime import datetime, timezone

    from delvecat_ingest.exchange import fetch, offers

    from .exchange_copies import export_rows
    from .test_exchange import FakeIndex

    es = build_here(FixtureTransport(FIXTURE), "es", "ES search head")
    es["instances"][0]["webUrl"] = "javascript:alert(1)"
    index = FakeIndex()
    index.send(export_rows(es, now=datetime(2026, 11, 20, tzinfo=timezone.utc)), "es-sh")
    notes: list[str] = []
    got = fetch(index, "delvecat_exchange", offers(index)[0], notes=notes)
    assert "webUrl" not in got["instances"][0]
    assert any("ES search head" in n and "web address" in n for n in notes)
