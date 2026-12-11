import pytest

from delvecat_ingest.spl import analyze, expand_macros, split_top


def refs(spl, macros=None, **kw):
    resolver = (lambda name: macros.get(name)) if macros else None
    return sorted(analyze(spl, resolver, **kw).refs)


def R(edge, type_, name, pattern=False):
    return (edge, type_, name, pattern)


def test_split_respects_quotes_brackets_and_backticks():
    assert split_top('index=a "x|y" | stats count | eval b="|"', "|") == [
        'index=a "x|y" ',
        " stats count ",
        ' eval b="|"',
    ]
    assert split_top("search [search index=b | head 1] | stats c", "|") == [
        "search [search index=b | head 1] ",
        " stats c",
    ]
    assert split_top("`m(a|b)` | x", "|") == ["`m(a|b)` ", " x"]


@pytest.mark.parametrize(
    "spl,expected",
    [
        (
            "index=web sourcetype=access_combined status=500",
            [R("reads", "index", "web"), R("reads", "sourcetype", "access_combined")],
        ),
        (
            'search index="web" sourcetype = "access combined"',
            [R("reads", "index", "web"), R("reads", "sourcetype", "access combined")],
        ),
        ("INDEX=web", [R("reads", "index", "web")]),
        ("index::web", [R("reads", "index", "web")]),
        (
            "index=web* OR index=summary_?",
            [R("reads", "index", "summary_?", True), R("reads", "index", "web*", True)],
        ),
        (
            'index IN (web, firewall) sourcetype IN ("a",b)',
            [
                R("reads", "index", "firewall"),
                R("reads", "index", "web"),
                R("reads", "sourcetype", "a"),
                R("reads", "sourcetype", "b"),
            ],
        ),
        ("index=web NOT index=summary_web index!=_internal", [R("reads", "index", "web")]),
        ("index=web NOT (index=a OR sourcetype=b)", [R("reads", "index", "web")]),
        ("index=web NOT (NOT index=a)", [R("reads", "index", "a"), R("reads", "index", "web")]),
        (
            "eventtype=failed_login tag=authentication tag::action=success",
            [
                R("uses", "eventtype", "failed_login"),
                R("uses", "tag", "authentication"),
                R("uses", "tag", "success"),
            ],
        ),
        ('index=web "index=notreal" uri="/index=x"', [R("reads", "index", "web")]),
    ],
)
def test_base_search_terms(spl, expected):
    assert refs(spl) == expected


def test_eval_and_where_fields_named_index_are_not_reads():
    assert refs('index=web | eval index="other" | where index="x" | stats count by index') == [
        R("reads", "index", "web")
    ]


@pytest.mark.parametrize(
    "spl,expected",
    [
        ("| tstats count where index=fw by sourcetype", [R("reads", "index", "fw")]),
        (
            "| tstats summariesonly=t count from datamodel=Network_Traffic.All_Traffic "
            "where All_Traffic.action=blocked by All_Traffic.src",
            [R("reads", "dataModel", "Network_Traffic")],
        ),
        (
            "| datamodel Authentication Failed_Authentication search",
            [R("reads", "dataModel", "Authentication")],
        ),
        ("| pivot Acme_Web Requests count(Requests) AS c", [R("reads", "dataModel", "Acme_Web")]),
        ("| from datamodel:Acme_Web.Requests", [R("reads", "dataModel", "Acme_Web")]),
        ("| from lookup:asset_owners", [R("reads", "lookup", "asset_owners")]),
        (
            '| from savedsearch:"Web - Error Owners"',
            [R("reads", "savedSearch", "Web - Error Owners")],
        ),
        ('| from lookup:"my lookup"', [R("reads", "lookup", "my lookup")]),
        ('| from datamodel:"Acme_Web.Requests"', [R("reads", "dataModel", "Acme_Web")]),
        (
            "| inputlookup append=t asset_owners.csv where owner=netops",
            [R("reads", "lookup", "asset_owners.csv")],
        ),
        (
            "index=fw | lookup local=t asset_owners ip AS src_ip OUTPUT owner",
            [R("reads", "index", "fw"), R("uses", "lookup", "asset_owners")],
        ),
        (
            "index=fw | stats count by src | outputlookup create_empty=f fw_counts.csv",
            [R("reads", "index", "fw"), R("writes", "lookup", "fw_counts.csv")],
        ),
        (
            "index=web | stats count | collect index=summary_web source=x",
            [R("reads", "index", "web"), R("writes", "index", "summary_web")],
        ),
        (
            "index=web | stats count | collect",
            [R("reads", "index", "web"), R("writes", "index", "summary")],
        ),
        (
            '| savedsearch "Web - Top Error Pages"',
            [R("reads", "savedSearch", "Web - Top Error Pages")],
        ),
        (
            '| loadjob savedsearch="admin:acme_web:Web - Top Error Pages"',
            [R("reads", "savedSearch", "Web - Top Error Pages")],
        ),
        ("| metadata type=sourcetypes index=web", [R("reads", "index", "web")]),
        (
            "| mstats avg(cpu) WHERE index=infra_metrics span=1m",
            [R("reads", "index", "infra_metrics")],
        ),
        (
            "| rest /services/server/info | table version",
            [R("reads", "restEndpoint", "/services/server/info")],
        ),
    ],
)
def test_commands(spl, expected):
    assert refs(spl) == expected


def test_subsearches_are_followed():
    spl = (
        "index=web [search index=firewall action=blocked | fields src_ip"
        " | rename src_ip AS clientip]"
        " | join type=left clientip [| inputlookup asset_owners.csv]"
        " | append [search index=wineventlog | stats count]"
    )
    assert refs(spl) == [
        R("reads", "index", "firewall"),
        R("reads", "index", "web"),
        R("reads", "index", "wineventlog"),
        R("reads", "lookup", "asset_owners.csv"),
    ]


MACROS = {
    "web_idx": ("index=web sourcetype=access_combined", []),
    "rare_port_threshold(1)": ("stats count by src_ip, dest_port | where count >= $min$", ["min"]),
    "outer(2)": ("`web_idx` status=$code$ | `limit($n$)`", ["code", "n"]),
    "limit(1)": ("head $n$", ["n"]),
    "loop": ("`loop`", []),
}


def test_macro_expansion_with_args_and_nesting():
    text, used, unresolved = expand_macros("`outer(500, 10)` | stats count", MACROS.get)
    text = " ".join(text.split())
    assert "index=web sourcetype=access_combined status=500" in text
    assert "head 10" in text
    assert used == ["outer(2)"]
    assert unresolved == []


def test_macro_reads_are_attributed_and_direct_macros_listed():
    a = analyze("`outer(404, 5)` | `rare_port_threshold(3)` | lookup missing_lookup ip", MACROS.get)
    assert ("reads", "index", "web", False) in a.refs
    assert ("uses", "macro", "outer(2)", False) in a.refs
    assert ("uses", "macro", "rare_port_threshold(1)", False) in a.refs
    assert ("uses", "macro", "web_idx", False) not in a.refs  # nested: belongs to outer
    assert a.macros == ["outer(2)", "rare_port_threshold(1)"]
    assert not a.implicit_index


def test_unresolved_and_recursive_macros():
    a = analyze("`nope` index=web | `other(1,2)`", MACROS.get)
    assert a.unresolved_macros == ["nope", "other(2)"]
    assert ("reads", "index", "web", False) in a.refs
    b = analyze("`loop` index=x", MACROS.get)
    assert "(macro nesting too deep)" in b.unresolved_macros


def test_macro_names_with_empty_parens_and_quoted_backticks():
    assert expand_macros('`web_idx()` "`not_a_macro`"', MACROS.get)[1] == ["web_idx"]


def test_implicit_index_and_fragments():
    assert analyze("error OR fail | stats count").implicit_index
    assert not analyze("index=web error").implicit_index
    assert not analyze("| makeresults").implicit_index
    assert not analyze("EventCode=4625", fragment=True).implicit_index
    assert not analyze("eventtype=failed_login | stats count").implicit_index


def test_dashboard_tokens_are_dynamic():
    a = analyze("index=$idx$ sourcetype=access_combined | lookup $lk$ x")
    assert a.dynamic
    assert sorted(a.refs) == [R("reads", "sourcetype", "access_combined")]
    assert not a.implicit_index  # a token may well be an index


def test_empty_and_garbage_do_not_crash():
    for spl in (
        "",
        "   ",
        "|",
        "| | |",
        "index=",
        '"unterminated',
        "[[[",
        "`",
        "NOT",
        "(((index=a",
    ):
        analyze(spl)


def test_comments_are_ignored():
    a = analyze(
        "index=web ```skip `fake_macro` index=hidden``` | stats count ```end```", MACROS.get
    )
    assert sorted(a.refs) == [R("reads", "index", "web")]
    assert a.unresolved_macros == []


def test_token_built_macros_are_dynamic_not_unresolved():
    a = analyze("`$base_search$($host|s$)` | `dmc_$type$_rangemap`", MACROS.get)
    assert a.unresolved_macros == [] and a.dynamic


def test_macro_with_token_arguments_is_used_and_expanded():
    macros = {"env_filter(1)": ("index=web env=$env$", ["env"])}
    a = analyze("`env_filter($env_tok$)` | stats count by host", macros.get)
    assert sorted(a.refs) == [R("reads", "index", "web"), R("uses", "macro", "env_filter(1)")]
    assert a.macros == ["env_filter(1)"] and a.unresolved_macros == []
    assert a.dynamic
    text, used, _ = expand_macros("`env_filter($env_tok$)`", macros.get)
    assert "index=web env=$env_tok$" in text and used == ["env_filter(1)"]
    # A macro that does not exist is reported by its arity, as without tokens.
    b = analyze("index=a `nope($tok$, 2)`", macros.get)
    assert b.unresolved_macros == ["nope(2)"] and b.dynamic


def test_subsearches_and_fragments_that_start_with_a_command_run_it():
    # Splunk runs a command at the start of a subsearch without a pipe.
    a = analyze("index=fw [inputlookup bad_ips.csv | fields src_ip] | stats count by src_ip")
    assert sorted(a.refs) == [R("reads", "index", "fw"), R("reads", "lookup", "bad_ips.csv")]
    assert not a.implicit_index
    integrity = (
        "| rest splunk_server=$splunk_server$ /services/server/info | fields splunk_server"
        " | join type=outer splunk_server [rest splunk_server=$splunk_server$"
        " /services/server/status/installed-file-integrity\n    | fields splunk_server check_ready]"
    )
    assert not analyze(integrity).implicit_index
    # appendpipe and foreach run commands on the results so far.
    for spl in (
        "index=a | stats count | appendpipe [stats count | where count=0]",
        "index=a | stats count by host | foreach count* [eval <<FIELD>>=<<FIELD>>+1]",
        "index=a | stats count by host | appendpipe [search host=web* | stats sum(count)]",
    ):
        a = analyze(spl)
        assert sorted(a.refs) == [R("reads", "index", "a")] and not a.implicit_index, spl
    assert analyze("index=a | appendpipe [stats count | where count=0]").commands == {
        "appendpipe",
        "stats",
        "where",
    }
    # So is a dashboard post-process search, or a macro body.
    a = analyze("lookup users uid OUTPUT name | table uid name", fragment=True)
    assert sorted(a.refs) == [R("uses", "lookup", "users")]
    assert a.commands == {"lookup", "table"}
    assert analyze("stats count by host", fragment=True).commands == {"stats"}
    assert refs("outputlookup\tout.csv", fragment=True) == [R("writes", "lookup", "out.csv")]


def test_brackets_that_start_with_search_terms_stay_search_terms():
    assert refs("index=a [search index=b | fields x]") == [
        R("reads", "index", "a"),
        R("reads", "index", "b"),
    ]
    assert refs("index=a [index=b sourcetype=c | fields x]") == [
        R("reads", "index", "a"),
        R("reads", "index", "b"),
        R("reads", "sourcetype", "c"),
    ]
    assert refs("index=a [host=a OR host=b]") == [R("reads", "index", "a")]
    assert analyze("index=a [search error | fields host]").implicit_index
    assert analyze("index=a [host=a OR host=b]").implicit_index  # searches default indexes
    # A fragment that starts with search terms (an eventtype, a constraint) is unchanged.
    assert refs("sourcetype=x lookup", fragment=True) == [R("reads", "sourcetype", "x")]


def test_not_before_a_subsearch_negates_only_the_subsearch():
    assert refs("index=fw NOT [| inputlookup allow.csv | fields src] sourcetype=fw:traffic") == [
        R("reads", "index", "fw"),
        R("reads", "lookup", "allow.csv"),
        R("reads", "sourcetype", "fw:traffic"),
    ]
    a = analyze("NOT [| inputlookup allow.csv | fields src] index=fw | stats count")
    assert sorted(a.refs) == [R("reads", "index", "fw"), R("reads", "lookup", "allow.csv")]
    assert not a.implicit_index


def test_subsearches_inside_parentheses_are_followed():
    assert refs("index=a (src=1 OR [| inputlookup hosts.csv | fields src])") == [
        R("reads", "index", "a"),
        R("reads", "lookup", "hosts.csv"),
    ]
    # Nested ones too, through the subsearch they are in.
    assert refs("index=a ([search index=b ([| inputlookup c.csv])] OR x=1)") == [
        R("reads", "index", "a"),
        R("reads", "index", "b"),
        R("reads", "lookup", "c.csv"),
    ]


def test_command_names_end_at_any_whitespace():
    a = analyze("index=a | eval\n x=1\n| outputlookup\n out.csv")
    assert sorted(a.refs) == [R("reads", "index", "a"), R("writes", "lookup", "out.csv")]
    assert a.commands == {"eval", "outputlookup"}
    a = analyze("index=a | collect\tindex=summary_a | delete\n")
    assert R("writes", "index", "summary_a") in a.refs
    assert a.commands == {"collect", "delete"}


def test_escaped_backslash_before_a_closing_quote():
    assert refs(r'index=a source="C:\\temp\\" sourcetype=win') == [
        R("reads", "index", "a"),
        R("reads", "source", "C:\\temp\\"),
        R("reads", "sourcetype", "win"),
    ]
    # An escaped quote still does not end the string, after an escaped backslash too.
    for spl in (
        r'index=a source="say \"hi\" sourcetype=x" sourcetype=win',
        r'index=a source="C:\\\" sourcetype=x" sourcetype=win',
    ):
        not_source = [r for r in refs(spl) if r[1] != "source"]
        assert not_source == [R("reads", "index", "a"), R("reads", "sourcetype", "win")], spl


def test_metadata_and_eventcount_wildcard_index_is_only_a_pattern():
    for spl in ("| metadata type=sourcetypes index=*", "| eventcount summarize=false index=web*"):
        index_refs = {r for r in analyze(spl).refs if r[1] == "index"}
        assert index_refs and all(r[3] for r in index_refs), spl  # no exact index:* / index:web*
    assert ("reads", "index", "main", False) in analyze("| eventcount index=main").refs
    assert ("reads", "index", "main", False) in analyze("| metadata type=hosts index=main").refs


def test_loadjob_saved_search_name_may_hold_colons():
    a = analyze('| loadjob savedsearch="admin:search:Web: Errors by host"')
    assert ("reads", "savedSearch", "Web: Errors by host", False) in a.refs
    assert ("reads", "savedSearch", "Errors", False) in analyze("| loadjob savedsearch=Errors").refs


def test_implicit_index_ignores_subsearch_knowledge_objects():
    a = analyze("sourcetype=access [search eventtype=bad_hosts | fields host] | stats count")
    assert a.implicit_index
    assert ("uses", "eventtype", "bad_hosts", False) in a.refs
    assert not analyze("eventtype=web [search index=a | fields host]").implicit_index


def test_unresolved_macro_in_base_search_is_not_an_implicit_index():
    a = analyze("`web_data` sourcetype=access | stats count")
    assert not a.implicit_index
    assert a.unresolved_macros == ["web_data"]
    # An unresolved macro further down says nothing about the base search.
    assert analyze("sourcetype=access | `my_stats`").implicit_index


def test_dollar_in_a_macro_argument_is_not_a_token():
    macros = {"strip(1)": ('replace(x, "$re$", "")', ["re"])}
    a = analyze('index=a | eval x=`strip("^\\d+$")`', macros.get)
    assert not a.dynamic
    assert a.macros == ["strip(1)"]
    assert analyze("index=a | eval x=`strip($tok$)`", macros.get).dynamic


def test_source_terms_are_read():
    assert R("reads", "source", "/var/log/app.log") in refs("index=a source=/var/log/app.log")
    assert ("reads", "source", "*splunkd.log", True) in analyze("source=*splunkd.log").refs
    assert not [r for r in refs("index=a NOT source=/tmp/x") if r[1] == "source"]
