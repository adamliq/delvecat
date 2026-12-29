"""Targets of a transforms.conf FORMAT that takes groups of its REGEX ($1), and the sourcetype
splits they make (FortiGate's force_sourcetype_fortigate)."""

from __future__ import annotations

import time

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.knowledge import (
    extract_index_time_rules,
    extract_transforms,
    index_time_actions,
)
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.regex_choices import MAX_VALUES, format_values, group_choices
from delvecat_ingest.transport import EndpointNotFound

# As the Fortinet FortiGate add-on ships it.
FGT_REGEX = r'^(?=.*\bdevid="?F(?:G|W|\dK)[^"\s]*"?).*?\btype="?(traffic|utm|event|anomaly)\b'
FGT = ["fortigate_traffic", "fortigate_utm", "fortigate_event", "fortigate_anomaly"]


def test_a_group_of_plain_choices_gives_every_value():
    assert format_values(FGT_REGEX, "fortigate_$1") == (FGT, False)
    # Groups that do not capture ((?:...), lookaheads, classes with brackets) are skipped.
    assert group_choices(r"(?:x)(?=y)[(](a|b)(?P<n>c\.d|e\-f)", 2) == ["c.d", "e-f"]
    assert format_values(r"(a|b)_(c|d)", "$1:$2") == (["a:c", "a:d", "b:c", "b:d"], False)
    assert format_values(None, "plain") == (["plain"], False)


def test_a_group_that_can_match_other_text_comes_from_the_event():
    for regex in (r"(\w+)", r"(a|b)?", r"(a|b)+", r"(a.c)", r"(a|(b))", r"(a|b", r"x", r"(a|\d)"):
        assert format_values(regex, "st_$1") == ([], True), regex
    assert format_values("(a)", "$2") == ([], True)
    # Too many values (choices multiply) are not listed.
    many = "(" + "|".join(f"v{i}" for i in range(MAX_VALUES + 1)) + ")"
    assert format_values(many, "$1") == ([], True)


def test_group_numbers_with_two_digits():
    regex = "".join(f"({c})" for c in "abcdefghij")
    assert format_values(regex, "$10-$1") == (["j-a"], False)


def test_long_regex_is_read_quickly_and_not_run():
    # CPU time, not the clock: tests run in parallel (pytest -n auto) share the CPUs.
    start = time.process_time()
    assert format_values("(" * 100_000, "$1") == ([], True)
    assert format_values("(a|b)" + "x" * 100_000, "$1") == ([], True)  # too long to read
    assert time.process_time() - start < 1


def test_transform_lists_the_sourcetypes_fortigate_splits_into():
    c = {
        "DEST_KEY": "MetaData:Sourcetype",
        "REGEX": FGT_REGEX,
        "FORMAT": "sourcetype::fortigate_$1",
    }
    assert index_time_actions(c) == [{"action": "setSourcetype", "targets": FGT}]
    c = {"DEST_KEY": "MetaData:Host", "REGEX": r"devname=(\S+)", "FORMAT": "host::$1"}
    assert index_time_actions(c) == [{"action": "setHost", "fromEvent": True}]


def test_split_sourcetype_feeds_the_sourcetypes_it_becomes():
    ns = "/servicesNS/-/-/"
    routes = {
        ns + "data/transforms/extractions": [
            (
                "force_sourcetype_fortigate",
                {
                    "SOURCE_KEY": "_raw",
                    "DEST_KEY": "MetaData:Sourcetype",
                    "REGEX": FGT_REGEX,
                    "FORMAT": "sourcetype::fortigate_$1",
                },
            )
        ],
        ns + "configs/conf-transforms": [],
        ns + "configs/conf-props": [
            (
                "fortigate_log",
                {"TRANSFORMS-force_sourcetype_fortigate": "force_sourcetype_fortigate"},
            ),
            ("fgt_log", {"TRANSFORMS-force_sourcetype_fgt": "force_sourcetype_fortigate"}),
        ],
    }

    class Mem:
        def get(self, path, params=None):
            if path not in routes:
                raise EndpointNotFound(path)
            app = {"app": "Splunk_TA_fortinet_fortigate"}
            return {"entry": [{"name": n, "content": c, "acl": app} for n, c in routes[path]]}

    out = ExtractResult()
    ctx = Ctx(Mem(), "acme")
    out.entities.append(
        entity(
            id="acme:sourcetype:fortigate_log",
            type="sourcetype",
            name="fortigate_log",
            instance="acme",
        )
    )
    extract_transforms(ctx, out)
    extract_index_time_rules(ctx, out)
    feeds = {(r.known, r.target.type, r.target.name) for r in out.refs if r.edge_type == "feeds"}
    for st in ("fortigate_log", "fgt_log"):
        for t in FGT:
            assert (f"acme:sourcetype:{st}", "sourcetype", t) in feeds
    log = next(e for e in out.entities if e["name"] == "fortigate_log")
    rule = log["properties"]["indexTime"][0]
    assert rule["actions"] == ["setSourcetype"] and rule["targets"] == sorted(FGT)
    assert "fromEvent" not in rule
    # fgt_log had no definition read and no events yet: the rules still describe it.
    fgt = [e for e in out.entities if e["id"] == "acme:sourcetype:fgt_log"]
    assert len(fgt) == 1 and fgt[0]["properties"]["indexTime"][0]["targets"] == sorted(FGT)


def test_red_team_cases():
    # A group a match may leave unset gives "" ($1 is then empty).
    assert format_values(r"(a|b)|c", "st_$1") == (["st_a", "st_b", "st_"], False)
    assert format_values(r"(?:x(a|b))?y", "st_$1") == (["st_a", "st_b", "st_"], False)
    assert format_values(r"(?!x(a|b))", "st_$1")[0][-1] == "st_"
    # Groups beside the one taken ((?:G|W) in FortiGate's lookahead) do not make it optional.
    assert format_values(FGT_REGEX, "fortigate_$1") == (FGT, False)
    # Ignoring case lets other spellings through.
    assert format_values(r"(?i)type=(traffic|utm)", "st_$1") == (["st_traffic", "st_utm"], True)
    assert format_values(r"(?i:type=(traffic|utm))", "st_$1")[1] is True
    # Values with hidden characters or too long are left out, and said to come from the event.
    assert format_values("(a\u202eb|c)", "st_$1") == (["st_c"], True)
    assert format_values("(a\x01b|c)", "st_$1") == (["st_c"], True)
    assert format_values("(" + "a" * 300 + "|b)", "st_$1") == (["st_b"], True)
    assert format_values(r"(a|b){2}", "st_$1") == ([], True)
    assert format_values(r"(a[|]b|c)", "st_$1") == ([], True)


def test_pattern_stanzas_make_no_sourcetype():
    ns = "/servicesNS/-/-/"
    routes = {
        ns + "data/transforms/extractions": [
            (
                "t",
                {"DEST_KEY": "MetaData:Sourcetype", "REGEX": "(a|b)", "FORMAT": "sourcetype::x_$1"},
            )
        ],
        ns + "configs/conf-transforms": [],
        ns + "configs/conf-props": [
            ("(?::){0}cisco:*", {"TRANSFORMS-x": "t"}),
            ("real", {"TRANSFORMS-x": "t"}),
        ],
    }

    class Mem:
        def get(self, path, params=None):
            if path not in routes:
                raise EndpointNotFound(path)
            return {
                "entry": [{"name": n, "content": c, "acl": {"app": "a"}} for n, c in routes[path]]
            }

    out = ExtractResult()
    ctx = Ctx(Mem(), "acme")
    extract_transforms(ctx, out)
    extract_index_time_rules(ctx, out)
    assert sorted(e["name"] for e in out.entities if e["type"] == "sourcetype") == ["real"]
