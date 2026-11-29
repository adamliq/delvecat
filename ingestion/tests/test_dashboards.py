import json

from delvecat_ingest.dashboards import MAX_QUERY_CHARS, dashboard_references, parse_dashboard

# A panel search of over 4,000 characters whose lookups come at the very end.
ZONE = '| eval zone_{0:03d}=if(cidrmatch("10.{0}.0.0/16", src_ip), "z{0}", null()) '
LONG = (
    "index=fw sourcetype=acme:fw "
    + "".join(ZONE.format(i) for i in range(60))
    + "| lookup assets ip AS src_ip OUTPUT owner | outputlookup fw_zones.csv"
)


def test_simple_xml_inline_saved_and_post_process():
    xml = """<form version="1.1"><label>Web</label>
  <search id="base"><query>index=web | fields status uri</query></search>
  <fieldset><input type="dropdown" token="host"><label>Host</label>
    <search><query>| tstats count where index=web by host</query></search></input></fieldset>
  <row><panel><title>Errors</title><table>
    <search base="base"><query>| search status>=500 | stats count by uri</query></search>
  </table></panel>
  <panel><chart><title>Top pages</title><search ref="Web - Top Error Pages"/></chart></panel></row>
</form>"""
    framework, searches, warnings = parse_dashboard(xml)
    assert framework == "simpleXmlForm" and warnings == []
    got = [(s.kind, s.title, s.query, s.ref, s.base) for s in searches]
    assert got == [
        ("inline", None, "index=web | fields status uri", None, None),
        ("inline", "Host", "| tstats count where index=web by host", None, None),
        ("postProcess", "Errors", "| search status>=500 | stats count by uri", None, "base"),
        ("savedSearch", "Top pages", None, "Web - Top Error Pages", None),
    ]


def test_dashboard_studio_definition_with_odd_items():
    def studio(definition: str) -> str:
        return f'<dashboard version="2"><definition><![CDATA[{definition}]]></definition>' + (
            "</dashboard>"
        )

    good = {"type": "ds.search", "options": {"query": "index=web"}}
    for definition in (
        json.dumps({"dataSources": {"ds1": None, "ds2": good}}),
        json.dumps(
            {
                "visualizations": {"v1": None, "v2": {"dataSources": None}},
                "dataSources": {"ds2": good},
            }
        ),
        json.dumps({"dataSources": {"ds2": {"type": "ds.search", "options": None}}}),
        "[]",
        "null",
    ):
        framework, searches, warnings = parse_dashboard(studio(definition))
        assert framework == "dashboardStudio" and warnings == []
        assert [s.query for s in searches] in ([], ["index=web"])
        assert dashboard_references(studio(definition))["visualizations"] == []


def test_dashboard_studio_definition():
    definition = {
        "dataSources": {
            "ds1": {"type": "ds.search", "options": {"query": "index=firewall | timechart count"}},
            "ds2": {"type": "ds.savedSearch", "options": {"ref": "Firewall - Denied"}},
            "ds3": {"type": "ds.chain", "options": {"extend": "ds1", "query": "| head 5"}},
        },
        "visualizations": {
            "v1": {
                "type": "splunk.line",
                "title": "Blocked over time",
                "dataSources": {"primary": "ds1"},
            }
        },
    }
    xml = (
        f'<dashboard version="2"><label>SOC</label><definition><![CDATA['
        f"{json.dumps(definition)}]]></definition></dashboard>"
    )
    framework, searches, _ = parse_dashboard(xml)
    assert framework == "dashboardStudio"
    assert [(s.kind, s.title, s.query, s.ref, s.base) for s in searches] == [
        ("inline", "Blocked over time", "index=firewall | timechart count", None, None),
        ("savedSearch", None, None, "Firewall - Denied", None),
        ("postProcess", None, "| head 5", None, "ds1"),
    ]


def test_hostile_or_broken_xml_is_reported_not_raised():
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;">]><dashboard>&lol2;</dashboard>'
    )
    framework, searches, warnings = parse_dashboard(bomb)
    assert searches == [] and warnings and "could not parse" in warnings[0]
    assert parse_dashboard("<dashboard><row>")[2]
    assert parse_dashboard("") == ("other", [], [])
    assert parse_dashboard('<view template="x"/>')[0] == "html"


def _panel(query):
    return (
        "<panel><title>Zones</title><table><search>"
        f"<query><![CDATA[{query}]]></query></search></table></panel>"
    )


def _dashboard(query):
    return f"<dashboard><row>{_panel(query)}</row></dashboard>"


def test_long_panel_searches_are_kept_whole():
    assert len(LONG) > 4000
    _, searches, _ = parse_dashboard(_dashboard(LONG))
    stored = searches[0].as_dict()
    assert stored["query"] == LONG and "truncated" not in stored


def test_only_a_huge_search_is_cut_and_marked():
    huge = "index=fw " + "| eval x=1 " * (MAX_QUERY_CHARS // 10)
    _, searches, _ = parse_dashboard(_dashboard(huge))
    stored = searches[0].as_dict()
    assert MAX_QUERY_CHARS >= 100_000
    assert stored["query"] == huge[:MAX_QUERY_CHARS] and stored["truncated"] is True


def test_lineage_sees_the_end_of_a_long_panel_search():
    """Lineage analyses the stored text, so lookups at the end of a long search count."""
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.connectors.splunk.extras import extract_panels
    from delvecat_ingest.connectors.splunk.knowledge import extract_dashboards
    from delvecat_ingest.lineage import derive
    from delvecat_ingest.model import ExtractResult

    views = {
        "/servicesNS/-/-/data/ui/views": {"eai:data": _dashboard(LONG)},
        "/servicesNS/-/-/data/ui/panels": {"eai:data": _panel(LONG)},  # a prebuilt panel
    }

    class Views:
        def get(self, path, params=None):
            return {"entry": [{"name": "fw_zones", "content": views[path],
                               "acl": {"app": "search", "sharing": "app"}}]}  # fmt: skip

    out = ExtractResult()
    extract_dashboards(Ctx(Views(), "acme"), out)
    extract_panels(Ctx(Views(), "acme"), out)
    assert [e["type"] for e in out.entities] == ["dashboard", "panel"]
    wanted = {("index", "fw"), ("lookup", "assets"), ("lookup", "fw_zones.csv")}
    for e in out.entities:
        assert wanted <= {(r.target.type, r.target.name) for r in derive([e])}, e["type"]
