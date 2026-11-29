from delvecat_ingest.spl import analyze
from delvecat_ingest.spl_fields import analyze_fields


def used(spl):
    return {u["name"]: u["how"] for u in analyze_fields(spl).to_json()["used"]}


def outputs(spl):
    o = analyze_fields(spl).to_json().get("outputs")
    return None if o is None else {x["name"]: x["from"] for x in o}


def test_filters_aggregates_and_group_by():
    spl = (
        "index=fw sourcetype=acme:fw action=blocked dest_port>1024 NOT src_zone=trusted "
        "| stats count dc(dest_port) as ports by src_ip | where ports > 20"
    )
    assert used(spl) == {
        "action": ["filter"],
        "dest_port": ["filter", "aggregate"],
        "src_zone": ["filter"],
        "src_ip": ["groupBy", "output"],
    }
    assert outputs(spl) == {"count": [], "ports": ["dest_port"], "src_ip": ["src_ip"]}


def test_meta_and_internal_fields_are_not_source_fields():
    assert used("index=web sourcetype=access_combined earliest=-1d | stats count by _time") == {}


def test_eval_and_rename_trace_derived_fields_to_their_sources():
    spl = (
        "index=web status>=500 | eval slow=if(response_time>2,1,0), user=lower(user) "
        "| rename clientip as src | stats sum(slow) as slow_count by user, src "
        "| sort - slow_count | table user src slow_count"
    )
    u = used(spl)
    assert u["response_time"] == ["eval"]
    assert u["user"] == ["eval", "output"]
    assert u["clientip"] == ["rename"]
    assert "slow" not in u and "slow_count" not in u and "src" not in u
    assert outputs(spl) == {"user": ["user"], "src": ["clientip"], "slow_count": ["response_time"]}


def test_quoted_field_names_and_functions():
    u = used(
        'index=x | where like(\'user name\', "a%") AND isnotnull(dest) | eval n=len("literal")'
    )
    assert u == {"user name": ["filter"], "dest": ["filter"]}


def test_lookup_inputs_and_outputs():
    spl = (
        "index=fw | lookup asset_owners ip AS dest_ip OUTPUT owner AS dest_owner, site "
        "| table dest_ip dest_owner site"
    )
    assert used(spl) == {"dest_ip": ["lookup", "select", "output"]}
    assert outputs(spl) == {"dest_ip": ["dest_ip"], "dest_owner": ["dest_ip"], "site": ["dest_ip"]}


def test_rex_iplocation_and_bin_create_fields():
    spl = (
        'index=os EventCode=4625 | rex field=Message "Account Name:\\s+(?<acct>\\S+)" '
        "| iplocation prefix=src_ src | bin _time span=1h | stats count by acct, src_Country"
    )
    assert used(spl) == {"EventCode": ["filter"], "Message": ["extract"], "src": ["enrich"]}
    assert outputs(spl) == {"count": [], "acct": ["Message"], "src_Country": ["src"]}


def test_tstats_on_a_data_model():
    a = analyze_fields(
        "| tstats summariesonly=t count from datamodel=Authentication "
        "where Authentication.action=failure by Authentication.user span=1h"
    )
    assert a.source == "datamodel"
    assert {u["name"]: u["how"] for u in a.to_json()["used"]} == {
        "Authentication.action": ["filter"],
        "Authentication.user": ["groupBy", "output"],
    }


def test_subsearch_outputs_filter_the_outer_search():
    spl = "index=fw [ search index=threat | fields src_ip ] | stats count by dest_ip"
    assert used(spl) == {"src_ip": ["filter", "select"], "dest_ip": ["groupBy", "output"]}
    # A lookup subsearch's fields are not fields of the events.
    assert used("index=fw [| inputlookup bad_ips | fields ip] | stats count") == {"ip": ["filter"]}


def test_other_sources():
    assert analyze_fields('| inputlookup assets where owner="soc" | table ip').source == "lookup"
    assert analyze_fields("| rest /services/server/info | table version").source == "other"
    assert (
        analyze_fields("| from datamodel:Web.Web | stats count by Web.status").source == "datamodel"
    )


def test_unknown_shapes_leave_outputs_unknown():
    assert outputs("index=x | stats count by a, b | xyseries a b count") is None
    assert outputs("index=x | eval y=1") is None  # every event field is still there
    assert outputs("index=x | table a b | join a [search index=y]") is None
    # References after an opaque command are not counted as source fields.
    assert used("index=x | stats count by a, b | xyseries a b count | where zzz > 1") == {
        "a": ["groupBy"],
        "b": ["groupBy"],
    }


def test_after_stats_only_its_columns_exist():
    assert used("index=x | stats count by a | where b > 1 | table a count") == {
        "a": ["groupBy", "output"]
    }


def test_dedup_sort_join_and_top():
    u = used(
        "index=web | dedup session_id sortby -_time | join type=left user [search index=hr] "
        "| sort - bytes | top limit=5 uri_path by status"
    )
    assert u == {
        "session_id": ["dedup"],
        "user": ["join"],
        "bytes": ["sort"],
        "uri_path": ["groupBy", "output"],
        "status": ["groupBy", "output"],
    }


def test_tokens_and_wildcards_are_skipped():
    # A token value still filters on the field; token field names and wildcards are skipped.
    assert used("index=web user=$user$ | table src* | stats count by $field$") == {
        "user": ["filter"]
    }


def masked(spl):
    o = analyze_fields(spl).to_json().get("outputs") or []
    return {x["name"]: x.get("masked", False) for x in o}


def test_counts_and_hashes_hide_values():
    spl = (
        "index=fw | eval h=sha256(src_ip), u=lower(user) "
        "| stats count dc(dest_ip) as dests values(dest_port) as ports by h, u "
        "| rename h as host_hash | table host_hash u dests ports count"
    )
    assert masked(spl) == {
        "host_hash": True,
        "u": False,
        "dests": True,
        "ports": False,
        "count": False,  # no source fields at all
    }
    # A hashed field passed through is not reported as output.
    assert used("index=fw | eval src_ip=md5(src_ip) | table src_ip") == {"src_ip": ["eval"]}


def fragment_used(spl):
    return {u["name"]: u["how"] for u in analyze(spl, fragment=True).fields.to_json()["used"]}


def test_subsearches_and_fragments_that_start_with_a_command():
    # [inputlookup ...] reads a lookup: its fields only filter the outer search.
    assert used("index=fw [inputlookup bad_ips.csv | fields src_ip] | stats count by src_ip") == {
        "src_ip": ["filter", "groupBy", "output"]
    }
    # appendpipe and foreach run on the results so far: count is not a source field.
    assert used("index=a | appendpipe [stats count | where count=0]") == {}
    assert used(
        "index=a | stats sum(bytes) as total by host | appendpipe [stats sum(total) as total]"
    ) == {"bytes": ["aggregate"], "host": ["groupBy"]}
    assert used("index=a | appendpipe [stats count by user]") == {"user": ["groupBy"]}
    assert used("index=a | foreach bytes_* [eval <<FIELD>>=round('<<FIELD>>' / 1024, 2)]") == {}
    # Dashboard post-process searches and macro bodies.
    assert fragment_used("lookup users uid OUTPUT name | table uid name") == {
        "uid": ["lookup", "select", "output"]
    }
    assert fragment_used("stats count by host") == {"host": ["groupBy", "output"]}
    assert fragment_used(
        'eval search=if(length(search) > 150, substr(search, 0, 150) + "...", search)'
    ) == {"search": ["eval"]}


def test_eval_dot_concatenation():
    assert used('index=a | eval full=first." ".last') == {"first": ["eval"], "last": ["eval"]}
    assert used("index=a | eval full=first . last, x='a b'.c") == {
        "first": ["eval"],
        "last": ["eval"],
        "a b": ["eval"],
        "c": ["eval"],
    }
    spl = 'index=hr | eval id="SSN-".ssn | table id name'
    assert outputs(spl) == {"id": ["ssn"], "name": ["name"]}
    # Dotted names are still names.
    assert used('index=a | eval u=lower(Authentication.user), v=a.b."!"') == {
        "Authentication.user": ["eval"],
        "a.b": ["eval"],
    }
    assert used("index=a | where x > 1.5e3") == {"x": ["filter"]}


def test_quoted_field_names_with_spaces():
    spl = 'index=a | rename dest as "Dest IP" | table source_ip "Dest IP"'
    assert used(spl) == {"dest": ["rename"], "source_ip": ["select", "output"]}
    assert outputs(spl) == {"source_ip": ["source_ip"], "Dest IP": ["dest"]}
    assert outputs('index=a | stats count by "Source IP", dest') == {
        "count": [],
        "Source IP": ["Source IP"],
        "dest": ["dest"],
    }


def test_command_names_end_at_any_whitespace():
    spl = "index=a | eval\n x=y+1 | stats sum(x)"
    assert used(spl) == {"y": ["eval"]}
    assert outputs(spl) == {"sum(x)": ["y"]}


def test_fragments_starting_with_other_commands_run_them():
    for cmd in (
        "head 10 limit=5",
        "tail 5",
        "reverse",
        "transaction host maxspan=5m",
        "geostats count",
    ):
        a = analyze(f"{cmd} | stats count by host", fragment=True)
        assert cmd.split()[0] in a.commands, cmd
        names = {u["name"] for u in a.fields.to_json()["used"]}
        assert names <= {"host"}, (cmd, names)


def test_foreach_placeholders_inside_names_are_skipped():
    spl = "index=a | foreach bytes_* [eval kb_<<MATCHSTR>> = bytes_<<MATCHSTR>> / 1024]"
    assert used(spl) == {}
    spl = "index=a | foreach * [eval <<FIELD>>_kb = <<FIELD>>_raw / 1024 + size]"
    assert used(spl) == {"size": ["eval"]}


def test_names_differing_only_in_case_sort_the_same_every_time():
    for spl in ("index=a host=x Host=y HOST=z", "index=a HOST=z Host=y host=x"):
        names = [u["name"] for u in analyze_fields(spl).to_json()["used"]]
        assert names == ["HOST", "Host", "host"], spl


def test_spaced_comparison_operators_keep_the_filter():
    for op in (">=", "<=", "!=", ">", "<", "="):
        assert used(f"index=a bytes {op} 100") == {"bytes": ["filter"]}, op
