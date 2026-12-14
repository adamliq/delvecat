"""rsyslog configuration reader: listeners, templates and rules from the two sample files,
RainerScript forms the samples do not use, the lint checks, the destinations a Splunk
monitor input would read, and what is never kept (comments, secrets, addresses)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from delvecat_ingest import rsyslog
from delvecat_ingest.rsyslog import (
    CHECKS,
    DEFAULT_RSYSLOG_PATH,
    MAX_FILES,
    RSYSLOG_PATH,
    RSYSLOG_PATHS,
    destinations,
    lint,
    parse,
    parse_path_list,
    regex_to_python,
    sample_path,
)

SAMPLES = Path(__file__).parent / "fixtures" / "rsyslog-samples"
PATH = "/etc/rsyslog.d/remote.conf"


def sample(name: str) -> str:
    return (SAMPLES / f"{name}.conf").read_bytes().decode("utf-8")


def line_of(text: str, needle: str) -> int:
    """The 1-based line of the first line holding ``needle``."""
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    raise AssertionError(f"{needle!r} not in text")


def everything(text: str) -> str:
    """parse, lint and destinations of ``text`` as one JSON string."""
    parsed = parse(text, PATH)
    linted = lint(parsed)
    return json.dumps([parsed, linted, destinations(parsed, linted)])


def by_line(parsed: dict) -> dict[int, dict]:
    return {r["line"]: r for r in parsed["rules"]}


def checks(items: list[dict]) -> list[tuple[str, int | None]]:
    return [(i["check"], i.get("line")) for i in items]


@pytest.fixture(scope="module")
def t1() -> dict:
    return parse(sample("template1"), PATH)


@pytest.fixture(scope="module")
def t2() -> dict:
    return parse(sample("template2"), PATH)


@pytest.fixture(scope="module")
def t2_lint(t2: dict) -> tuple[list[dict], list[dict]]:
    return lint(t2)


# --------------------------------------------------------------------------------------
# The sample files


def test_samples_are_crlf_and_unchanged() -> None:
    for name in ("template1", "template2"):
        raw = (SAMPLES / f"{name}.conf").read_bytes()
        assert b"\r\n" in raw
        assert raw.count(b"\r") == raw.count(b"\r\n")


def test_template1_listeners_globals_and_rulesets(t1: dict) -> None:
    assert t1["path"] == PATH
    assert t1["lines"] == 71
    assert t1["unparsed"] == 0
    assert t1["listeners"] == [
        {
            "protocol": "tcp",
            "port": "514",
            "ruleset": "remoteLogging",
            "line": 15,
            "syntax": "legacy",
        },
        {
            "protocol": "udp",
            "port": "514",
            "ruleset": "remoteLogging",
            "line": 17,
            "syntax": "legacy",
        },
    ]
    assert t1["globals"] == {
        "dirOwner": "splunk",
        "dirGroup": "splunk",
        "fileOwner": "splunk",
        "fileGroup": "splunk",
        "umask": "0000",
        "dirCreateMode": "0755",
        "fileCreateMode": "0755",
        "maxMessageSize": "32k",
        "mainQueueSize": "100000",
    }
    assert t1["globalLines"]["fileCreateMode"] == 30
    assert t1["globalLines"]["umask"] == 28
    assert t1["modules"] == ["imudp", "imtcp"]
    # $RulesetCreateMainQueue on line 35 comes before any $RuleSet: the default ruleset's
    assert t1["rulesets"] == [
        {"name": "RSYSLOG_DefaultRuleset", "queue": True, "line": 35},
        {"name": "remoteLogging", "queue": True, "line": 41},
    ]
    assert t1["rulesetAtEnd"] == "remoteLogging"


def test_template1_templates_and_rules(t1: dict) -> None:
    assert [(t["name"], t["line"], t["kind"], t["used"]) for t in t1["templates"]] == [
        ("Network1", 55, "string", True),
        ("Network2", 64, "string", True),
        ("CatchAll", 70, "string", True),
    ]
    network1 = t1["templates"][0]
    assert network1["text"] == (
        "/data/syslog/Network1/%HOSTNAME%/%HOSTNAME%_%$YEAR%%$MONTH%%$DAY%_%$HOUR%.log"
    )
    assert network1["parts"][:3] == [
        {"text": "/data/syslog/Network1/"},
        {"property": "hostname"},
        {"text": "/"},
    ]
    rules = t1["rules"]
    assert [(r["order"], r["line"], r["ruleset"], r["stop"], r["disabled"]) for r in rules] == [
        (1, 56, "remoteLogging", True, False),
        (2, 65, "remoteLogging", True, False),
        (3, 71, "remoteLogging", False, False),
    ]
    assert rules[0]["filter"] == {
        "kind": "property",
        "property": "hostname",
        "operator": "startswith",
        "negate": False,
        "value": "Dev-s",
        "text": ':hostname, startswith, "Dev-s"',
    }
    assert rules[0]["actions"][0]["type"] == "dynafile"
    assert rules[0]["actions"][0]["template"] == "Network1"
    assert rules[1]["filter"]["operator"] == "regex"
    assert rules[1]["filter"]["pattern"] == ".*-sw[0-9].*"
    # the catch-all
    assert rules[2]["filter"] == {"kind": "selector", "text": "*.*", "all": True}
    assert rules[2]["actions"] == [
        {"type": "dynafile", "template": "CatchAll", "destination": f"{PATH}#CatchAll"}
    ]


def test_template1_lint(t1: dict) -> None:
    items, notes = lint(t1)
    assert checks(items) == [("rsyslogFileMode", 30)]
    assert "0755" in items[0]["message"] and "0000" in items[0]["message"]
    assert set(checks(notes)) >= {
        ("noRateLimit", 17),
        ("dirMode", 29),
        ("defaultRulesetQueue", 35),
        ("rulesetLeaks", 41),
        ("hostFromSender", 55),
        ("leadingDotStar", 65),
        ("catchAllNoStop", 71),
    }
    # .* is not the glob-style misuse
    assert not [i for i in items if i["check"] == "rsyslogRegex"]


def test_template1_destinations(t1: dict) -> None:
    dests = destinations(t1)
    assert [d["key"] for d in dests] == [f"{PATH}#Network1", f"{PATH}#Network2", f"{PATH}#CatchAll"]
    network1 = dests[0]
    assert network1["kind"] == "dynafile"
    assert network1["template"] == "Network1"
    assert network1["globPath"] == "/data/syslog/Network1/*/*_*_*.log"
    assert network1["directory"] == "/data/syslog/Network1"
    assert network1["hostProperty"] == "hostname"
    assert network1["hostSegment"] == 4
    assert network1["dynamic"] == ["hostname", "$year", "$month", "$day", "$hour"]
    assert [(r["line"], r["status"]) for r in network1["rules"]] == [(56, "ok")]
    assert network1["catchAll"] is False
    assert sample_path(network1) == "/data/syslog/Network1/h0st/h0st_20260102_03.log"
    catch_all = dests[2]
    assert catch_all["catchAll"] is True
    assert catch_all["globPath"] == "/data/syslog/catchall/*/*_*-*-*.log"
    assert [n["check"] for n in catch_all["notes"]] == ["hostFromSender", "catchAllNoStop"]
    assert sample_path(catch_all) == "/data/syslog/catchall/h0st/h0st_2026-01-02.log"


def test_template2_listeners_globals_and_rulesets(t2: dict) -> None:
    assert t2["lines"] == 130
    assert t2["unparsed"] == 0
    common = {"ruleset": "remoteLogging", "rateLimitInterval": "5", "rateLimitBurst": "50000"}
    assert t2["listeners"] == [
        {"protocol": "tcp", "port": "514", **common, "line": 25, "syntax": "rainerscript"},
        {"protocol": "udp", "port": "514", **common, "line": 34, "syntax": "rainerscript"},
    ]
    assert t2["globals"] == {
        "maxMessageSize": "32k",
        "reverseLookupCacheTtlEnable": "on",
        "reverseLookupCacheTtl": "86400",
        "preserveCase": "off",
        "dirOwner": "splunk",
        "dirGroup": "splunk",
        "fileOwner": "splunk",
        "fileGroup": "splunk",
        "umask": "0000",
        "dirCreateMode": "0755",
        "fileCreateMode": "0755",
    }
    assert t2["globalLines"]["preserveCase"] == 22
    assert t2["globalLines"]["fileCreateMode"] == 50
    assert sorted(t2["modules"]) == ["imtcp", "imudp"]
    assert t2["rulesets"] == [{"name": "remoteLogging", "queue": True, "line": 52}]
    assert t2["rulesetAtEnd"] == "remoteLogging"


def test_template2_templates(t2: dict) -> None:
    assert [(t["name"], t["line"], bool(t.get("disabled"))) for t in t2["templates"]] == [
        ("RawDebug", 56, True),
        ("new", 62, False),
        ("FortigateDevname", 81, False),
        ("device78", 88, False),
        ("device99", 101, False),
        ("device44", 109, False),
        ("abc123", 116, False),
        ("CatchAll", 126, False),
    ]
    raw_debug = t2["templates"][0]
    assert raw_debug["used"] is False
    # a legacy template string turns \n into a newline
    assert raw_debug["text"].endswith("MSG=[%msg%]\n")
    fortigate = next(t for t in t2["templates"] if t["name"] == "FortigateDevname")
    regex_parts = [p for p in fortigate["parts"] if "regex" in p]
    assert len(regex_parts) == 2
    assert regex_parts[0]["property"] == "msg"
    assert regex_parts[0]["regex"] == {
        "expression": '^.{10,20}devname=\\"([^\\"]+)',
        "pattern": '^.{10,20}devname="([^\\x22\\x5c]+)',
        "ere": True,
        "submatch": 1,
        "nomatch": "DFLT",
    }
    assert fortigate["text"].startswith(
        '/data/syslog/firewall/fortigate/%msg:R,ERE,1,DFLT:^.{10,20}devname=\\"([^\\"]+)--end%/'
    )
    compiled = re.compile(regex_parts[0]["regex"]["pattern"])
    m = compiled.search('date=2026 devname="FG-FW01" x')
    assert m and m.group(1) == "FG-FW01"


def test_template2_rules_in_order(t2: dict) -> None:
    rules = t2["rules"]
    assert [(r["line"], r["disabled"], r["stop"]) for r in rules] == [
        (57, True, False),
        (63, False, True),
        (65, False, True),
        (68, False, True),
        (70, False, True),
        (72, False, True),
        (74, False, True),
        (82, False, True),
        (89, True, True),
        (91, False, True),
        (93, False, True),
        (102, False, True),
        (110, False, True),
        (112, False, True),
        (117, False, True),
        (119, False, True),
        (127, False, True),
    ]
    assert [r["order"] for r in rules] == list(range(1, 18))
    assert {r["ruleset"] for r in rules} == {"remoteLogging"}
    rule = by_line(t2)
    assert rule[63]["filter"]["property"] == "fromhost-ip"
    assert rule[63]["filter"]["value"] == "10.1.1.1"
    assert rule[63]["actions"] == [
        {"type": "dynafile", "template": "new", "destination": f"{PATH}#new"},
        {"type": "stop"},
    ]
    assert rule[82]["filter"]["operator"] == "ereregex"
    assert rule[82]["filter"]["pattern"] == ('^.{10,20}devname="[^\\x2d]{4}-[Ff][Ww][0-9][0-9]')
    assert rule[127]["filter"] == {"kind": "selector", "text": "*.*", "all": True}
    assert rule[127]["actions"][0]["template"] == "CatchAll"


def test_template2_duplicate_stop(t2: dict, t2_lint: tuple) -> None:
    rule = by_line(t2)[65]
    assert rule["stop"] is True
    assert rule["extraStops"] == 1
    assert rule["extraStopLines"] == [67]
    assert [a["type"] for a in rule["actions"]] == ["dynafile", "stop"]
    _, notes = t2_lint
    assert ("duplicateStop", 67) in checks(notes)


def test_template2_commented_out_rules_kept_disabled(t2: dict, t2_lint: tuple) -> None:
    rule = by_line(t2)
    debug = rule[57]
    assert debug["disabled"] is True
    assert debug["filter"]["value"] == "device-fr1"
    assert debug["actions"] == [
        {"type": "file", "path": "/var/log/device.log", "format": "RawDebug"}
    ]
    router = rule[89]
    assert router["disabled"] is True
    # "#& stop" on line 90 belongs to the commented-out rule
    assert router["stop"] is True
    assert router["filter"]["value"] == "abc[1-2]-rt*"
    items, notes = t2_lint
    # disabled rules are never linted, though line 89 has the same glob-style regex as 91
    assert not [i for i in items if i["line"] in (57, 89)]
    commented = next(n for n in notes if n["check"] == "commentedOut")
    assert "57" in commented["message"] and "89" in commented["message"]
    device78 = next(d for d in destinations(t2, t2_lint) if d["template"] == "device78")
    assert [(r["line"], r["status"]) for r in device78["rules"]] == [
        (89, "disabled"),
        (91, "ok"),
        (93, "ok"),
    ]


def test_commented_out_rule_alone_creates_no_destination() -> None:
    text = '#:hostname, isequal, "x" /var/log/x.log\n*.* /var/log/all.log\n& stop\n'
    parsed = parse(text, PATH)
    assert by_line(parsed)[1]["disabled"] is True
    assert [d["key"] for d in destinations(parsed)] == [f"{PATH}#/var/log/all.log"]


def test_plain_comments_are_not_rules() -> None:
    text = "# Classify the firewalls below\n# stop here, says the admin\n*.* /var/log/all.log\n"
    parsed = parse(text, PATH)
    assert [r["line"] for r in parsed["rules"]] == [3]
    assert parsed["unparsed"] == 0


def test_template2_catch_all(t2: dict, t2_lint: tuple) -> None:
    dests = destinations(t2, t2_lint)
    catch_all = [d for d in dests if d["catchAll"]]
    assert [d["template"] for d in catch_all] == ["CatchAll"]
    assert [(r["line"], r["status"]) for r in catch_all[0]["rules"]] == [(127, "ok")]
    _, notes = t2_lint
    assert "catchAllNoStop" not in [n["check"] for n in notes]


def test_template2_lint_findings(t2_lint: tuple) -> None:
    items, _ = t2_lint
    assert checks(items) == [
        ("rsyslogFileMode", 50),
        ("rsyslogRegex", 63),
        ("rsyslogRegex", 68),
        ("rsyslogPathFromMessage", 81),
        ("rsyslogRegex", 91),
        ("rsyslogRegex", 93),
        ("rsyslogRegex", 102),
        ("rsyslogRuleShadowed", 110),
        ("rsyslogRegex", 110),
        ("rsyslogRegex", 112),
        ("rsyslogRegex", 117),
        ("rsyslogRegex", 119),
    ]
    assert {i["check"] for i in items} <= set(CHECKS)


def test_template2_notes(t2_lint: tuple) -> None:
    _, notes = t2_lint
    found = set(checks(notes))
    assert found >= {
        ("preserveCase", 22),
        ("rateLimit", 25),
        ("rateLimit", 34),
        ("dirMode", 49),
        ("rulesetLeaks", 52),
        ("commentedOut", 57),
        ("hostFromSender", 62),
        ("duplicateStop", 67),
        ("leadingDotStar", 74),
        ("noMatchFolder", 81),
    }
    rate = next(n for n in notes if n["check"] == "rateLimit")
    assert "50000 every 5 seconds" in rate["message"]
    assert not {n["check"] for n in notes} & set(CHECKS)


def test_shadowed_rule(t2: dict, t2_lint: tuple) -> None:
    items, _ = t2_lint
    shadowed = [i for i in items if i["check"] == "rsyslogRuleShadowed"]
    assert len(shadowed) == 1
    item = shadowed[0]
    assert item["line"] == 110
    assert "line 63" in item["message"]
    assert "never matches" in item["message"]
    assert item["examples"] == ["10.1.1.11", "10.1.1.12", "10.1.1.13"]
    assert item["destination"] == f"{PATH}#device44"
    # every example is caught by line 63 first
    line63 = re.compile(by_line(t2)[63]["filter"]["pattern"])
    assert all(line63.search(x) for x in item["examples"])
    device44 = next(d for d in destinations(t2, t2_lint) if d["template"] == "device44")
    assert [(r["line"], r["status"]) for r in device44["rules"]] == [
        (110, "shadowed"),
        (112, "ok"),
    ]
    assert [i["check"] for i in device44["lint"]] == [
        "rsyslogRuleShadowed",
        "rsyslogRegex",
        "rsyslogRegex",
    ]


def test_partly_shadowed_rules() -> None:
    text = (
        ':hostname, startswith, "fw" /var/log/fw.log\n'
        "& stop\n"
        ':hostname, ereregex, "^(fw|sw)[0-9]" /var/log/net.log\n'
        "& stop\n"
        ':hostname, startswith, "fw1" /var/log/fw1.log\n'
        "& stop\n"
        'if $hostname == "core" or $hostname == "fw9" then /var/log/core.log\n'
        "& stop\n"
        ':hostname, isequal, "edge" /var/log/edge.log\n'
        "& stop\n"
    )
    parsed = parse(text, PATH)
    items, _ = lint(parsed)
    assert checks(items) == [
        ("rsyslogRuleShadowed", 3),
        ("rsyslogRuleShadowed", 5),
        ("rsyslogRuleShadowed", 7),
    ]
    assert "partly shadowed" in items[0]["message"]
    assert "never matches" in items[1]["message"]
    assert items[2]["examples"] == ["fw9"]
    status = {d["rules"][0]["line"]: d["rules"][0]["status"] for d in destinations(parsed)}
    assert status == {1: "ok", 3: "partlyShadowed", 5: "shadowed", 7: "partlyShadowed", 9: "ok"}


def test_glob_like_regex(t2_lint: tuple) -> None:
    items, _ = t2_lint
    glob = [i for i in items if i["check"] == "rsyslogRegex" and "zero or more" in i["message"]]
    assert [i["line"] for i in glob] == [91, 93, 112]
    by = {i["line"]: i for i in glob}
    assert by[112]["examples"] == ["abc1-n", "abc1-nx"]
    assert by[91]["examples"] == ["-rt00", "-rt00x"]


def test_unescaped_dots_match_more_than_written(t2: dict, t2_lint: tuple) -> None:
    items, _ = t2_lint
    dots = [i for i in items if i["check"] == "rsyslogRegex" and "unescaped ." in i["message"]]
    assert [i["line"] for i in dots] == [63, 68, 102, 110, 117, 119]
    rule = by_line(t2)
    for item in dots:
        pattern = re.compile(rule[item["line"]]["filter"]["pattern"])
        value = rule[item["line"]]["filter"]["value"]
        assert item["examples"]
        for example in item["examples"]:
            # matched, though not what was written
            assert pattern.search(example)
            assert example != value
    by = {i["line"]: i for i in dots}
    assert by[63]["examples"] == ["10x1x1x1", "110.1.1.1", "10.1.1.10"]
    assert "^ and $" in by[63]["message"]


def test_messages_never_embed_filter_values(t2: dict, t2_lint: tuple) -> None:
    items, notes = t2_lint
    values = {r["filter"]["value"] for r in t2["rules"] if r["filter"].get("value")}
    assert "10.1.1.1" in values
    for entry in items + notes:
        for value in values:
            assert value not in entry["message"], (entry["check"], value)
        assert not re.search(r"\d+\.\d+\.\d+\.\d+", entry["message"])
        for example in entry.get("examples", []):
            assert example not in entry["message"]


def test_path_from_message(t2: dict, t2_lint: tuple) -> None:
    items, notes = t2_lint
    item = next(i for i in items if i["check"] == "rsyslogPathFromMessage")
    assert item["line"] == 81
    assert "FortigateDevname" in item["message"]
    assert "secpath" in item["message"]
    assert item["destination"] == f"{PATH}#FortigateDevname"
    fortigate = next(d for d in destinations(t2, t2_lint) if d["template"] == "FortigateDevname")
    assert fortigate["hostProperty"] == "msg"
    assert fortigate["hostSegment"] == 5
    assert fortigate["globPath"] == "/data/syslog/firewall/fortigate/*/*_*_*.log"
    assert sample_path(fortigate) == "/data/syslog/firewall/fortigate/h0st/h0st_20260102_03.log"
    assert ("noMatchFolder", 81) in checks(notes)


def test_secpath_option_satisfies_path_check() -> None:
    text = (
        '$template Safe,"/data/%msg:R,ERE,1,DFLT:dev=([a-z]+)--end:secpath-replace%/x.log"\n'
        '$template Unsafe,"/data/%$!devname%/x.log"\n'
        '$template Sender,"/data/%programname%/x.log"\n'
        ':msg, contains, "dev=" ?Safe\n'
        "& stop\n"
        ':msg, contains, "app" ?Unsafe\n'
        "& stop\n"
        "*.* ?Sender\n"
        "& stop\n"
    )
    items, notes = lint(parse(text, PATH))
    assert checks(items) == [("rsyslogPathFromMessage", 2)]
    # a name the sender sets is a note, not a finding
    assert ("hostFromSender", 3) in checks(notes)


def test_file_mode(t2_lint: tuple) -> None:
    items, notes = t2_lint
    item = next(i for i in items if i["check"] == "rsyslogFileMode")
    assert item["line"] == 50
    assert "0755" in item["message"] and "0000" in item["message"]
    assert ("dirMode", 49) in checks(notes)
    safe = "$umask 0027\n$FileCreateMode 0640\n$DirCreateMode 0750\n*.* /var/log/all.log\n& stop\n"
    items, notes = lint(parse(safe, PATH))
    assert "rsyslogFileMode" not in [i["check"] for i in items]
    assert "dirMode" not in [n["check"] for n in notes]
    action_mode = 'action(type="omfile" file="/var/log/a.log" fileCreateMode="0644")\n'
    items, _ = lint(parse(action_mode, PATH))
    assert checks(items) == [("rsyslogFileMode", 1)]


def test_template_missing() -> None:
    text = (
        '$template Known,"/data/syslog/known/%FROMHOST-IP%/%$YEAR%.log"\n'
        ':hostname, isequal, "core1" ?Missing\n'
        "& stop\n"
        ':hostname, startswith, "edge" ?Later\n'
        "& stop\n"
        '$template Later,"/data/syslog/later/%FROMHOST%.log"\n'
        ':hostname, startswith, "lab" ?RSYSLOG_FileFormat\n'
        "& stop\n"
        ':hostname, startswith, "dc" ?Elsewhere\n'
        "& stop\n"
        "*.* ?Known\n"
        "& stop\n"
    )
    parsed = parse(text, PATH)
    items, _ = lint(parsed)
    assert checks(items) == [
        ("rsyslogTemplateMissing", 2),
        ("rsyslogTemplateMissing", 4),
        ("rsyslogTemplateMissing", 9),
    ]
    assert "Missing" in items[0]["message"] and "turns that action off" in items[0]["message"]
    assert "before it is defined (line 6)" in items[1]["message"]
    # a template another file defines is not missing
    items, _ = lint(parsed, other_templates=("Elsewhere",))
    assert checks(items) == [("rsyslogTemplateMissing", 2), ("rsyslogTemplateMissing", 4)]


def test_no_stop() -> None:
    text = ':fromhost-ip, isequal, "192.0.2.10" /var/log/a.log\n*.* /var/log/all.log\n'
    items, _ = lint(parse(text, PATH))
    assert checks(items) == [("rsyslogNoStop", 1)]
    assert "line 2" in items[0]["message"]
    assert items[0]["examples"] == ["192.0.2.10"]
    assert "192.0.2.10" not in items[0]["message"]
    with_stop = ':fromhost-ip, isequal, "192.0.2.10" /var/log/a.log\n& stop\n*.* /var/log/all.log\n'
    assert lint(parse(with_stop, PATH))[0] == []
    # the later rule never takes the same messages
    apart = ':hostname, isequal, "x" /var/log/a.log\n:hostname, isequal, "y" /var/log/b.log\n'
    assert lint(parse(apart, PATH))[0] == []


def test_ere_syntax_in_basic_regex() -> None:
    text = ':msg, regex, "fw+[0-9]" /var/log/fw.log\n& stop\n'
    parsed = parse(text, PATH)
    # + is a plain character in a POSIX basic regex
    pattern = by_line(parsed)[1]["filter"]["pattern"]
    assert pattern == "fw\\+[0-9]"
    assert re.search(pattern, "fw+1") and not re.search(pattern, "fww1")
    items, _ = lint(parsed)
    assert checks(items) == [("rsyslogRegex", 1)]
    assert "POSIX basic syntax" in items[0]["message"]
    assert "ereregex" in items[0]["message"]
    fine = ':msg, ereregex, "fw+[0-9]" /var/log/fw.log\n& stop\n'
    assert lint(parse(fine, PATH))[0] == []


def test_invalid_regex() -> None:
    text = ':msg, ereregex, "x{" /var/log/x.log\n& stop\n'
    parsed = parse(text, PATH)
    assert by_line(parsed)[1]["filter"]["pattern"] is None
    items, _ = lint(parsed)
    assert checks(items) == [("rsyslogRegex", 1)]
    assert "not a valid POSIX regular expression" in items[0]["message"]
    bad_template = (
        '$template Bad,"/data/%msg:R,ERE,1,DFLT:dev=([a-z]+--end:secpath-drop%.log"\n'
        "*.* ?Bad\n& stop\n"
    )
    items, _ = lint(parse(bad_template, PATH))
    assert checks(items) == [("rsyslogRegex", 1)]
    assert "Template Bad" in items[0]["message"]


def test_backslashes_in_filter_values() -> None:
    # in a quoted legacy filter value a single backslash is dropped: \d is the letter d
    text = ':hostname, regex, "^sw\\d\\d$" /var/log/sw.log\n& stop\n'
    parsed = parse(text, PATH)
    rule = by_line(parsed)[1]
    assert rule["filter"]["value"] == "^swdd$"
    assert rule["filter"]["backslashLost"] is True
    items, _ = lint(parsed)
    assert checks(items) == [("rsyslogRegex", 1)]
    assert "single backslash" in items[0]["message"]
    doubled = ':hostname, regex, "^sw\\\\.lab$" /var/log/sw.log\n& stop\n'
    rule = by_line(parse(doubled, PATH))[1]
    assert rule["filter"]["value"] == "^sw\\.lab$"
    assert "backslashLost" not in rule["filter"]
    # RainerScript string: \\d reaches the regex as \d, still the letter d in POSIX
    rs = "if re_match($hostname, '^sw\\\\d+$') then /var/log/sw.log\n& stop\n"
    items, _ = lint(parse(rs, PATH))
    assert checks(items) == [("rsyslogRegex", 1)]
    assert "plain letters" in items[0]["message"]


# --------------------------------------------------------------------------------------
# RainerScript forms the samples do not use

RAINERSCRIPT = """\
module(load="imtcp")
input(type="imtcp" port="10514" ruleset="edge")
template(name="perHost" type="list") {
    constant(value="/data/syslog/edge/")
    property(name="fromhost-ip")
    constant(value="/")
    property(name="$year")
    constant(value=".log")
}
template(name="plain" type="string" string="/data/syslog/plain/%HOSTNAME%.log")
ruleset(name="edge") {
    if $fromhost-ip == "192.0.2.10" or $fromhost-ip == "192.0.2.11" then {
        action(type="omfile" dynaFile="perHost")
        stop
    } else if re_match($hostname, '^fw[0-9]+$') and $msg contains "deny" then {
        action(type="omfwd" target="collector.example.net" port="10514" protocol="tcp")
        stop
    } else {
        call archive
    }
    if not ($programname startswith "kernel") then {
        action(type="omfile" file="/var/log/edge-other.log")
    }
}
ruleset(name="archive") {
    action(type="omfile" dynaFile="plain")
    stop
}
include(file="/etc/rsyslog.d/extra/*.conf")
"""


def test_rainerscript_objects() -> None:
    parsed = parse(RAINERSCRIPT, PATH)
    assert parsed["unparsed"] == 0
    assert parsed["listeners"] == [
        {"protocol": "tcp", "port": "10514", "ruleset": "edge", "line": 2, "syntax": "rainerscript"}
    ]
    assert [(r["name"], r["line"]) for r in parsed["rulesets"]] == [("edge", 11), ("archive", 25)]
    assert parsed["includes"] == ["/etc/rsyslog.d/extra/*.conf"]
    per_host, plain = parsed["templates"]
    assert per_host["kind"] == "list"
    assert per_host["text"] == "/data/syslog/edge/%fromhost-ip%/%$year%.log"
    assert per_host["parts"] == [
        {"text": "/data/syslog/edge/"},
        {"property": "fromhost-ip"},
        {"text": "/"},
        {"property": "$year"},
        {"text": ".log"},
    ]
    assert plain["kind"] == "string"
    assert plain["parts"][1] == {"property": "hostname"}


def test_rainerscript_if_else_chain() -> None:
    parsed = parse(RAINERSCRIPT, PATH)
    rule = by_line(parsed)
    first = rule[line_of(RAINERSCRIPT, "if $fromhost-ip ==")]
    assert first["ruleset"] == "edge"
    assert first["filter"]["kind"] == "expression"
    assert first["filter"]["match"] == "any"
    assert first["filter"]["conditions"] == [
        {"property": "fromhost-ip", "operator": "isequal", "negate": False, "value": "192.0.2.10"},
        {"property": "fromhost-ip", "operator": "isequal", "negate": False, "value": "192.0.2.11"},
    ]
    assert [a["type"] for a in first["actions"]] == ["dynafile", "stop"]
    assert first["stop"] is True

    second = rule[line_of(RAINERSCRIPT, "} else if re_match")]
    assert second["filter"]["match"] == "all"
    conditions = second["filter"]["conditions"]
    # the else branch carries "not" the first condition
    assert [(c["property"], c["operator"], c["negate"]) for c in conditions] == [
        ("fromhost-ip", "isequal", True),
        ("fromhost-ip", "isequal", True),
        ("hostname", "ereregex", False),
        ("msg", "contains", False),
    ]
    assert conditions[2]["pattern"] == "^fw[0-9]+$"
    forward = second["actions"][0]
    assert forward["type"] == "forward"
    assert (forward["protocol"], forward["target"], forward["port"]) == (
        "tcp",
        "collector.example.net",
        "10514",
    )

    last = rule[line_of(RAINERSCRIPT, "} else {")]
    assert last["actions"] == [{"type": "call", "ruleset": "archive"}]
    # (not a) and not (b and c) is not a plain list of conditions
    assert last["filter"]["conditions"] is None
    assert last["filter"]["evaluable"] is False

    kernel = rule[line_of(RAINERSCRIPT, "if not ($programname")]
    assert kernel["filter"]["conditions"] == [
        {"property": "programname", "operator": "startswith", "negate": True, "value": "kernel"}
    ]
    assert kernel["actions"][0] == {
        "type": "file",
        "path": "/var/log/edge-other.log",
        "destination": f"{PATH}#/var/log/edge-other.log",
    }

    archive = rule[line_of(RAINERSCRIPT, 'dynaFile="plain"')]
    assert archive["ruleset"] == "archive"
    assert archive["filter"] is None
    assert archive["stop"] is True


def test_rainerscript_destinations_and_notes() -> None:
    parsed = parse(RAINERSCRIPT, PATH)
    items, notes = lint(parsed)
    assert items == []
    assert "includeNotRead" in [n["check"] for n in notes]
    # rules in a ruleset() { } block cannot be added to by later files
    assert "catchAllNoStop" not in [n["check"] for n in notes]
    dests = {d["key"]: d for d in destinations(parsed, (items, notes))}
    assert list(dests) == [
        f"{PATH}#perHost",
        f"{PATH}#forward-1",
        f"{PATH}#/var/log/edge-other.log",
        f"{PATH}#plain",
    ]
    per_host = dests[f"{PATH}#perHost"]
    assert per_host["hostProperty"] == "fromhost-ip"
    assert per_host["hostSegment"] == 4
    assert per_host["globPath"] == "/data/syslog/edge/*/*.log"
    assert sample_path(per_host) == "/data/syslog/edge/h0st/2026.log"
    forward = dests[f"{PATH}#forward-1"]
    assert forward["kind"] == "forward"
    assert (forward["protocol"], forward["target"], forward["port"]) == (
        "tcp",
        "collector.example.net",
        "10514",
    )
    assert "collector" not in forward["name"]
    assert sample_path(forward) is None
    plain = dests[f"{PATH}#plain"]
    assert plain["hostSegment"] is None
    assert sample_path(plain) == "/data/syslog/plain/h0st.log"
    assert sample_path(plain, {"hostname": "fw01"}) == "/data/syslog/plain/fw01.log"


def test_mixed_and_or_and_comparisons() -> None:
    text = (
        'if ($hostname startswith "fw" or $hostname startswith "sw") and '
        "$syslogseverity <= 4 then /var/log/net.log\n"
        "& stop\n"
        'if $fromhost-ip != "192.0.2.1" and not ($msg contains "debug") then /var/log/b.log\n'
    )
    parsed = parse(text, PATH)
    first, second = parsed["rules"]
    assert first["filter"]["kind"] == "expression"
    assert first["stop"] is True
    assert second["filter"]["match"] == "all"
    assert [(c["operator"], c["negate"]) for c in second["filter"]["conditions"]] == [
        ("isequal", True),
        ("contains", True),
    ]


def test_legacy_forward_actions() -> None:
    text = (
        "*.* @192.0.2.20\n"
        "*.* @@relay.example.org:10514\n"
        "*.* :omrelp:relp.example.org:2514\n"
        "*.* @@(z9)[2001:db8::1]:6514;RSYSLOG_ForwardFormat\n"
        "*.* stop\n"
    )
    parsed = parse(text, PATH)
    forwards = [r["actions"][0] for r in parsed["rules"][:4]]
    assert [(a["type"], a["protocol"], a["target"], a["port"]) for a in forwards] == [
        ("forward", "udp", "192.0.2.20", "514"),
        ("forward", "tcp", "relay.example.org", "10514"),
        ("forward", "relp", "relp.example.org", "2514"),
        ("forward", "tcp", "2001:db8::1", "6514"),
    ]
    assert forwards[3]["format"] == "RSYSLOG_ForwardFormat"
    dests = destinations(parsed)
    assert [d["key"] for d in dests] == [f"{PATH}#forward-{n}" for n in range(1, 5)]
    assert [d["name"] for d in dests] == [
        "Forward over UDP to port 514",
        "Forward over TCP to port 10514",
        "Forward over RELP to port 2514",
        "Forward over TCP to port 6514",
    ]
    assert all(d["catchAll"] for d in dests)


def test_actions_after_stop_are_dead() -> None:
    text = ':hostname, isequal, "x" /var/log/a.log\n& stop\n& /var/log/never.log\n'
    parsed = parse(text, PATH)
    rule = parsed["rules"][0]
    assert rule["actions"][-1]["dead"] is True
    assert rule["actions"][-1]["line"] == 3
    assert [d["key"] for d in destinations(parsed)] == [f"{PATH}#/var/log/a.log"]
    assert "deadAction" in [n["check"] for n in lint(parsed)[1]]


def test_parse_result_is_plain_json(t2: dict) -> None:
    assert json.loads(json.dumps(t2)) == t2
    again = parse(sample("template2"), PATH)
    assert again == t2
    assert [d["key"] for d in destinations(again)] == [d["key"] for d in destinations(t2)]
    # no shared objects: changing one rule's filter leaves the result of a new parse alone
    again["rules"][1]["filter"]["value"] = "changed"
    assert parse(sample("template2"), PATH)["rules"][1]["filter"]["value"] == "10.1.1.1"


def test_destination_keys_follow_the_file() -> None:
    a = destinations(parse(sample("template1"), "/etc/rsyslog.d/a.conf"))
    b = destinations(parse(sample("template1"), "/etc/rsyslog.d/b.conf"))
    assert [d["key"] for d in a] == [k.replace("b.conf", "a.conf") for k in (d["key"] for d in b)]
    assert all(d["config"] == "/etc/rsyslog.d/a.conf" for d in a)


# --------------------------------------------------------------------------------------
# Line endings


@pytest.mark.parametrize("name", ["template1", "template2"])
def test_line_endings_and_bom(name: str) -> None:
    text = sample(name)
    expected = parse(text, PATH)
    for variant in (
        text.replace("\r\n", "\n"),
        text.replace("\r\n", "\r"),
        "﻿" + text,
        "﻿" + text.replace("\r\n", "\n"),
        text.replace("\r\n", " \t\r\n"),
    ):
        assert parse(variant, PATH) == expected


def test_line_continuation_keeps_first_line() -> None:
    text = ':hostname, isequal, \\\n    "x" /var/log/a.log\n& stop\n*.* /var/log/b.log\n'
    parsed = parse(text, PATH)
    assert [(r["line"], r["filter"].get("value")) for r in parsed["rules"]] == [
        (1, "x"),
        (4, None),
    ]


# --------------------------------------------------------------------------------------
# What is never kept


def test_comments_are_never_kept() -> None:
    dump = everything(sample("template1")) + everything(sample("template2"))
    for word in (
        "ORGANISATION",
        "Fred",
        "Flintstone",
        "fred",
        "barney",
        "Created base config",
        "Lets start",
        "DEBUGGING",
        "Classify",
        "first 100 characters",
        "leave as legacy",
    ):
        assert word not in dump, word


SECRETS = "\n".join(
    [
        "# Maintainer: Wilma Example <wilma@example.com>",
        'module(load="imtcp" streamDriver.mode="1" '
        'streamDriver.keyFile="/etc/pki/rsyslog/private-key.pem")',
        'global(defaultNetstreamDriverKeyFile="/etc/pki/rsyslog/global-key.pem" '
        'workDirectory="/var/spool/rsyslog")',
        "$DefaultNetstreamDriverKeyFile /etc/pki/legacy-key.pem",
        "$ActionLibdbiPassword Secret4",
        'input(type="imtcp" port="6514" ruleset="secure" '
        'streamDriver.keyFile="/etc/pki/rsyslog/input-key.pem")',
        ':msg, contains, "bob@example.com" /var/log/bob.log',
        "& stop",
        ":ommysql:dbhost,syslogdb,dbuser,Secret1",
        'action(type="omhttp" server="hec.example.com" '
        'httpheaders=["Authorization: Bearer abc123token"] pwd="Secret2")',
        'action(type="omkafka" topic="logs" '
        'confParam=["sasl.password=Secret3", "bootstrap.servers=k:9092"])',
        'action(type="omelasticsearch" server="es" uid="esuser42" pwd="Secret5")',
        'action(type="mmrfc5424addhmac" key="Secret6")',
        "if $msg contains 'password=hunter2' then stop",
        ':msg, regex, "token=Secret7" /var/log/token.log',
        "*.* :omrelp:relay.example.org:2514",
        "",
    ]
)


def test_secrets_are_never_kept() -> None:
    dump = everything(SECRETS)
    for secret in (
        "Secret1",
        "Secret2",
        "Secret3",
        "Secret4",
        "Secret5",
        "Secret6",
        "Secret7",
        "abc123token",
        "Bearer",
        "hunter2",
        "esuser42",
        "dbuser",
        "private-key.pem",
        "global-key.pem",
        "legacy-key.pem",
        "input-key.pem",
        "wilma",
        "Wilma",
        "bob@example.com",
    ):
        assert secret not in dump, secret
    parsed = parse(SECRETS, PATH)
    rule = by_line(parsed)
    # an email in a filter becomes <user>; a cleaned value is never evaluated
    assert rule[7]["filter"]["value"] == "<user>"
    assert rule[7]["filter"]["evaluable"] is False
    assert rule[15]["filter"]["pattern"] is None
    # modules are named, their parameters are not kept
    modules = [a["module"] for r in parsed["rules"] for a in r["actions"] if a["type"] == "other"]
    assert modules == ["ommysql", "omhttp", "omkafka", "omelasticsearch", "mmrfc5424addhmac"]
    assert parsed["globals"] == {"workDirectory": "/var/spool/rsyslog"}
    assert parsed["listeners"][0]["protocol"] == "tls"


def test_cleaned_values_are_not_linted() -> None:
    # "bob@example.com" is kept as <user>: nothing is worked out from the cleaned value
    text = ':msg, contains, "bob@example.com" /var/log/a.log\n*.* /var/log/all.log\n'
    items, _ = lint(parse(text, PATH))
    assert all("<user>" not in json.dumps(i) for i in items)


# --------------------------------------------------------------------------------------
# Which files can be read


def test_path_list_restricted() -> None:
    assert parse_path_list("", True) == (DEFAULT_RSYSLOG_PATH,)
    assert parse_path_list(None, True) == (DEFAULT_RSYSLOG_PATH,)
    assert parse_path_list(" , ", True) == (DEFAULT_RSYSLOG_PATH,)
    assert parse_path_list(
        " /etc/rsyslog.conf , /etc/rsyslog.d/remote.conf,/etc/rsyslog.d/*.conf,/etc/rsyslog.conf",
        True,
    ) == ("/etc/rsyslog.conf", "/etc/rsyslog.d/remote.conf", "/etc/rsyslog.d/*.conf")
    for bad in (
        "/etc/shadow",
        "/etc/rsyslog.d/../shadow.conf",
        "/tmp/x.conf",
        "rsyslog.conf",
        "etc/rsyslog.conf",
        "/etc/rsyslog.d/remote.conf/../../shadow",
        "/etc/rsyslog.d/sub/remote.conf",
        "/etc/rsyslog.d/remote.txt",
        "/etc/rsyslog.conf.bak",
    ):
        with pytest.raises(ValueError) as err:
            parse_path_list(f"/etc/rsyslog.conf, {bad}", True)
        assert bad in str(err.value)
        assert not RSYSLOG_PATH.match(bad)
        assert not RSYSLOG_PATHS.match(f"/etc/rsyslog.conf, {bad}")
    many = ",".join(f"/etc/rsyslog.d/f{n}.conf" for n in range(MAX_FILES + 1))
    with pytest.raises(ValueError):
        parse_path_list(many, True)
    assert RSYSLOG_PATHS.match(" /etc/rsyslog.conf , /etc/rsyslog.d/*.conf ")
    assert RSYSLOG_PATH.match(DEFAULT_RSYSLOG_PATH)


def test_path_list_unrestricted() -> None:
    assert parse_path_list("/tmp/x.conf, relative/y.conf,/tmp/x.conf", False) == (
        "/tmp/x.conf",
        "relative/y.conf",
    )
    assert parse_path_list("", False) == (DEFAULT_RSYSLOG_PATH,)
    with pytest.raises(ValueError):
        parse_path_list("/tmp/x\x00.conf", False)


# --------------------------------------------------------------------------------------
# POSIX regex to a pattern Python and JavaScript both accept

# (pattern, ERE, strings it matches, strings it does not)
CONVERSIONS = [
    ("10.1.1.1", False, ["10.1.1.1", "10.1.1.12", "110.1.1.1", "10x1y1z1"], ["10.2.1.1"]),
    ("^10[.]1[.]1[.]1$", False, ["10.1.1.1"], ["10.1.1.12", "10x1x1x1"]),
    ("a+b", False, ["a+b"], ["aab"]),
    ("a\\+b", False, ["aab", "ab"], ["b"]),
    ("a\\?b", False, ["b", "ab"], ["c"]),
    ("*x", False, ["*x"], ["x"]),
    ("a\\|b", False, ["b"], ["c"]),
    ("a\\{2\\}", False, ["aa"], ["a"]),
    ("x\\{1,3\\}y", False, ["xy", "xxxy"], ["y"]),
    ("x$y", False, ["x$y"], ["xy"]),
    ("\\d", False, ["d"], ["5"]),
    ('[^\\"]', False, ["a"], ["\\", '"']),
    ("a)", True, ["a)"], ["a"]),
    ('^.{10,20}devname="([^"]+)', True, ['0123456789devname="x"'], ['01devname="x"']),
    ("[[:digit:]]+", True, ["5"], ["x"]),
    ("[[:digit:]]\\{3\\}", False, ["123"], ["12"]),
    ("[[:space:]][[:alpha:]]", True, [" a"], ["aa"]),
    ("\\(ab\\)*c", False, ["ababc", "c"], ["d"]),
    ("\\(a\\)\\1", False, ["aa"], ["ab"]),
    ("(a)\\1", True, ["aa"], ["ab"]),
    ("a|b", False, ["a|b"], ["a"]),
    ("(a)", False, ["(a)"], ["a"]),
    ("a**", True, ["aaa"], []),
    ("a+?", True, ["", "a"], []),
    ("^*ab", False, ["*ab"], ["ab"]),
    ("[]a]", False, ["]", "a"], ["b"]),
    ("[a-]", False, ["-", "a"], ["b"]),
    ("[.-/]", False, [".", "/"], ["a"]),
    ("\\<word\\>", False, ["a word b"], ["swords"]),
    ("\\w\\W\\s\\S", False, ["a- x"], ["aaaa"]),
    ("\\`a\\'", False, ["a"], ["ba"]),
    ("a{,2}b", True, ["b", "aab"], []),
    ("\\.", False, ["."], ["a"]),
    ("abc[1-2]-ns*", False, ["abc1-n", "abc2-nss"], ["abc3-ns"]),
    ("nfw[0-9][0-9]l.domain.com", False, ["nfw01l.domain.com"], ["nfw1l.domain.com"]),
    ("café[éĀ]", False, ["caféĀ"], ["cafe"]),
]

INVALID = [
    ("x{", True),
    ("(*a)", True),
    ("a\\", False),
    ("[z-a]", False),
    ("[[:nope:]]", False),
    ("\\(a", False),
    ("a\\)", False),
    ("(a", True),
    ("\\1", False),
    ("+a", True),
    ("\\{1\\}a", False),
]


@pytest.mark.parametrize(("pattern", "ere", "yes", "no"), CONVERSIONS)
def test_regex_conversion(pattern: str, ere: bool, yes: list[str], no: list[str]) -> None:
    converted = regex_to_python(pattern, ere)
    assert converted is not None
    compiled = re.compile(converted)
    for text in yes:
        assert compiled.search(text), (converted, text)
    for text in no:
        assert not compiled.search(text), (converted, text)


def test_regex_conversion_examples() -> None:
    assert regex_to_python("10.1.1.1", False) == "10.1.1.1"
    assert regex_to_python("a+b", False) == "a\\+b"
    assert regex_to_python("a\\+b", False) == "a+b"
    assert regex_to_python("\\(ab\\)*c", False) == "(ab)*c"
    assert regex_to_python("[[:digit:]]+", True) == "[0-9]+"
    assert regex_to_python("(a)\\1", True) == "(a)(?:\\1)"
    assert regex_to_python("a**", True) == "(?:a*)*"
    # bracket members other than letters and digits are written as \xHH for both engines
    assert regex_to_python("^10[.]1$", False) == "^10[\\x2e]1$"


@pytest.mark.parametrize(("pattern", "ere"), INVALID)
def test_regex_conversion_invalid(pattern: str, ere: bool) -> None:
    assert regex_to_python(pattern, ere) is None


def test_every_sample_pattern_compiles(t1: dict, t2: dict) -> None:
    patterns = []
    for parsed in (t1, t2, parse(RAINERSCRIPT, PATH)):
        for rule in parsed["rules"]:
            f = rule["filter"] or {}
            conditions = [f] if f.get("kind") == "property" else f.get("conditions") or []
            patterns += [c["pattern"] for c in conditions if c.get("pattern")]
        for tpl in parsed["templates"]:
            patterns += [p["regex"]["pattern"] for p in tpl["parts"] if p.get("regex")]
    assert len(patterns) >= 16
    for pattern in patterns:
        re.compile(pattern)


def test_module_has_no_reference_to_real_system_files() -> None:
    # the parser reads text it is given; it never opens files itself
    source = Path(rsyslog.__file__).read_text(encoding="utf-8")
    assert "open(" not in source
    assert "read_text(" not in source
