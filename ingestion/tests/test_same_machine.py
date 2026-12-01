"""The roles of one machine linked by name (machines.py)."""

from __future__ import annotations

from delvecat_ingest.machines import link_same_machine, machine_name


def ent(id_: str, **props) -> dict:
    instance, type_, name = id_.split(":")
    return {"id": id_, "instance": instance, "type": type_, "name": name, "properties": props}


IMPORTED = {"from": "emea.json", "at": "2026-12-01T00:00:00Z", "by": "admin"}


def instances() -> list[dict]:
    return [
        {"id": "sh", "properties": {"serverName": "SPLK-SH01.corp.example"}},
        {"id": "ds", "properties": {"serverName": "splk-ds01"}},
        {"id": "stream", "properties": {}},
        {"id": "emea", "imported": IMPORTED, "properties": {"serverName": "web01"}},
        {"id": "emea-ds", "imported": IMPORTED, "properties": {}},
    ]


def entities() -> list[dict]:
    return [
        ent("sh:host:web01.corp.example"),
        ent("sh:forwarder:WEB01"),
        ent("ds:deploymentClient:dc-guid-1", hostname="web01"),
        ent("stream:streamForwarder:web01.corp.example"),
        ent("stream:streamForwarder:10.0.0.9"),
        ent("sh:host:splk-sh01"),
        ent("sh:host:10.0.0.5"),
        ent("sh:forwarder:10.0.0.5"),
        ent("sh:host:localhost"),
        ent("sh:soarApp:web01"),
        ent("sh:host:db01"),
        ent("sh:host:srv.site1.example"),
        ent("sh:host:srv.site2.example"),
        ent("sh:forwarder:srv"),
        ent("sh:forwarder:SRV.site2.example"),
        # An imported part of the deployment: its web01 is the same machine.
        ent("emea:host:web01"),
        ent("emea-ds:deploymentClient:web01"),
    ]


def linked(edges: list[dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for e in edges:
        assert e["type"] == "sameMachine"
        out.setdefault(e["from"], set()).add(e["to"])
        out.setdefault(e["to"], set()).add(e["from"])
    return out


def run():
    es = entities()
    edges = link_same_machine(es, instances())
    return {e["id"]: e for e in es}, linked(edges), edges


def test_names():
    assert machine_name("WEB01.corp.example.") == "web01.corp.example"
    for n in ("10.0.0.5", "fe80::1", "localhost", "", None):
        assert machine_name(n) is None


def test_roles_of_one_machine_imports_included():
    by_id, links, edges = run()
    assert links["sh:host:web01.corp.example"] == {
        "sh:forwarder:WEB01",
        "ds:deploymentClient:dc-guid-1",  # by the hostname it reports
        "stream:streamForwarder:web01.corp.example",
        "emea:host:web01",  # imported: part of the same deployment
        "emea-ds:deploymentClient:web01",
    }
    # Every pair once, from the role towards the host.
    assert len(edges) == len({(e["from"], e["to"]) for e in edges})
    assert {"from": "sh:forwarder:WEB01", "to": "sh:host:web01.corp.example"} in [
        {k: e[k] for k in ("from", "to")} for e in edges
    ]
    assert "sh:soarApp:web01" not in links


def test_addresses_loopback_and_lone_names():
    _, links, _ = run()
    for i in ("sh:host:10.0.0.5", "sh:forwarder:10.0.0.5", "stream:streamForwarder:10.0.0.9"):
        assert i not in links
    assert "sh:host:localhost" not in links and "sh:host:db01" not in links


def test_splunk_server_names():
    by_id, _, _ = run()
    assert by_id["sh:host:splk-sh01"]["properties"]["splunkServerOf"] == ["sh"]
    # web01 is the imported instance's own server, and every host or forwarder of it says so.
    assert by_id["emea:host:web01"]["properties"]["splunkServerOf"] == ["emea"]
    assert by_id["sh:host:web01.corp.example"]["properties"]["splunkServerOf"] == ["emea"]
    assert "splunkServerOf" not in by_id["ds:deploymentClient:dc-guid-1"]["properties"]


def test_different_domains_and_ambiguous_short_names():
    by_id, links, _ = run()
    assert links["sh:host:srv.site2.example"] == {"sh:forwarder:SRV.site2.example"}
    assert "sh:host:srv.site1.example" not in links
    assert "sh:forwarder:srv" not in links
    assert by_id["sh:forwarder:srv"]["properties"]["ambiguousMachineName"] == 2


def test_marks_are_worked_out_again():
    es = entities()
    db01 = next(e for e in es if e["id"] == "sh:host:db01")
    db01["properties"]["splunkServerOf"] = ["old"]
    db01["properties"]["ambiguousMachineName"] = 9
    link_same_machine(es, instances())
    assert db01["properties"] == {}


def test_a_large_group_is_not_linked():
    es = [ent(f"sh:host:web01.d{i}.example") for i in range(2)]
    es.append(ent("sh:forwarder:web01.d0.example"))
    es += [{**ent("sh:host:x"), "id": f"sh:host:n{i}", "name": "big.example"} for i in range(13)]
    links = linked(link_same_machine(es, [{"id": "sh"}]))
    assert links == {
        "sh:forwarder:web01.d0.example": {"sh:host:web01.d0.example"},
        "sh:host:web01.d0.example": {"sh:forwarder:web01.d0.example"},
    }
    # R-34: each object of the large group says why it is not linked.
    big = [e for e in es if e["name"] == "big.example"]
    assert {e["properties"].get("machineGroupTooLarge") for e in big} == {13}
    assert "machineGroupTooLarge" not in es[0]["properties"]
    # and the mark goes when the group is small again
    link_same_machine(es[:3] + big[:2], [{"id": "sh"}])
    assert "machineGroupTooLarge" not in big[0]["properties"]
