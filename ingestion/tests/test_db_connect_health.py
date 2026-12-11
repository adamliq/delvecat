"""DB Connect: custom JDBC URLs, output column mappings, broken references, run status."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import db_connect
from delvecat_ingest.connectors.db_connect import parse_jdbc_url
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 11, 25, 22, 0, tzinfo=timezone.utc)
NS = "/servicesNS/nobody/splunk_app_db_connect/configs/conf-"
SECRET = "Sup3r-Secret!"


class Mem:
    def __init__(self, routes, searches=None):
        self.routes, self.searches, self.ran = routes, searches or {}, []

    def get(self, path, params=None):
        if path not in self.routes:
            raise EndpointNotFound(path)
        return {"entry": [{"name": n, "content": c, "acl": {}} for n, c in self.routes[path]]}

    def search(self, name, spl, earliest="-24h", latest="now"):
        self.ran.append((name, spl, earliest))
        return self.searches.get(name, [])


ROUTES = {
    NS + "identities": [
        ("reader", {"username": "svc_reader", "password": SECRET}),
        ("old", {"username": "svc_old", "password": SECRET, "disabled": "1"}),
    ],
    NS + "db_connections": [
        (
            "crm",
            {
                "connection_type": "postgres",
                "host": "pg",
                "port": "5432",
                "database": "crm",
                "identity": "reader",
            },
        ),
        (
            "legacy",
            {
                "connection_type": "generic_mssql",
                "identity": "reader",
                "customizedJdbcUrl": "jdbc:sqlserver://mssql.acme:1433;databaseName=legacy;"
                f"user=sa;password={SECRET}",
            },
        ),
        ("reporting", {"connection_type": "postgres", "host": "rep", "identity": "retired"}),
        ("archive", {"connection_type": "postgres", "host": "arc", "identity": "old"}),
        ("off", {"connection_type": "mysql", "host": "m", "identity": "reader", "disabled": "1"}),
    ],
    NS + "db_inputs": [
        (
            "orders",
            {
                "connection": "crm",
                "mode": "rising",
                "query": "SELECT * FROM sales.orders",
                "index": "db",
            },
        ),
        (
            "kpis",
            {
                "connection": "reporting",
                "mode": "batch",
                "query": "SELECT * FROM kpi",
                "index": "db",
            },
        ),
        ("ghost", {"connection": "nowhere", "query": "SELECT 1 FROM t", "index": "db"}),
        ("stale", {"connection": "off", "query": "SELECT * FROM t2", "index": "db"}),
        ("idle", {"connection": "crm", "query": "SELECT * FROM sales.customers", "index": "db"}),
        (
            "parked",
            {"connection": "crm", "query": "SELECT * FROM x", "index": "db", "disabled": "1"},
        ),
    ],
    NS + "db_outputs": [
        (
            "fraud",
            {
                "connection": "crm",
                "table_name": "fraud_flags",
                "customized_mappings": "order_id:ORDER_ID:4, amount:AMOUNT:3",
                "search": "index=db | table order_id amount",
            },
        ),
    ],
    NS + "db_lookups": [],
}
METRICS = [
    {
        "job": "orders",
        "runs": "288",
        "failed": "0",
        "rows_read": "5120",
        "rows_written": "5120",
        "errors": "0",
        "last_status": "COMPLETED",
        "last": "1795644000",
    },
    {
        "job": "kpis",
        "runs": "7",
        "failed": "7",
        "rows_read": "0",
        "errors": "7",
        "last_status": "FAILED",
        "last": "1795640000",
    },
    {
        "job": "fraud",
        "runs": "144",
        "failed": "3",
        "rows_written": "41",
        "errors": "3",
        "last_status": "COMPLETED",
        "last": "1795643000",
    },
]


def build(searches=None):
    t = Mem(ROUTES, {"dbx_job_metrics": METRICS} if searches is None else searches)
    r = db_connect.extract(t, "hf")
    b = assemble([{"id": "hf", "name": "hf", "kind": "splunkEnterprise"}], r, NOW)
    return {e["name"]: e for e in b["entities"] if e["type"].startswith("db")}, b, t


def checks(e):
    return {
        c["check"]: (c["status"], c["message"]) for c in (e.get("health") or {}).get("checks", [])
    }


@pytest.mark.parametrize(
    "url, expected",
    [
        (
            "jdbc:sqlserver://mssql:1433;databaseName=legacy;password=x",
            {"host": "mssql", "port": "1433", "database": "legacy"},
        ),
        (
            "jdbc:mysql://u:pw@db1:3306/shop?password=x",
            {"host": "db1", "port": "3306", "database": "shop"},
        ),
        ("jdbc:oracle:thin:@ora:1521:ORCL", {"host": "ora", "port": "1521", "database": "ORCL"}),
        (
            "jdbc:oracle:thin:@//ora:1521/sales",
            {"host": "ora", "port": "1521", "database": "sales"},
        ),
        (
            "jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(HOST=o2)(PORT=1522))(CONNECT_DATA=(SERVICE_NAME=fin)))",
            {"host": "o2", "port": "1522", "database": "fin"},
        ),
        (
            "jdbc:snowflake://acct.snowflakecomputing.com/?db=AN&warehouse=W",
            {"host": "acct.snowflakecomputing.com", "database": "AN"},
        ),
        (
            "jdbc:sqlserver://[::1]:1433;database=x",
            {"host": "[::1]", "port": "1433", "database": "x"},
        ),
        (
            "jdbc:mariadb://maria.corp:3306/inventory?user=bob&password=Pw-9",
            {"host": "maria.corp", "port": "3306", "database": "inventory"},
        ),
        (
            "jdbc:postgresql://pg.corp:5432/analytics?user=bob&password=Pw-9&ssl=true",
            {"host": "pg.corp", "port": "5432", "database": "analytics"},
        ),
        (
            "jdbc:sqlserver://mssql.corp:1433;databaseName=legacy;user=sa;password=Pw-9",
            {"host": "mssql.corp", "port": "1433", "database": "legacy"},
        ),
        (
            "jdbc:oracle:thin:@ora.corp:1521/sales.corp",
            {"host": "ora.corp", "port": "1521", "database": "sales.corp"},
        ),
        # user/password@ before the address, even with "@" in the password
        (
            "jdbc:oracle:thin:scott/Pw@9@ora.corp:1521:ORCL",
            {"host": "ora.corp", "port": "1521", "database": "ORCL"},
        ),
        (
            "jdbc:oracle:thin:@tcps://ora.corp:2484/sales.corp?wallet_location=/w",
            {"host": "ora.corp", "port": "2484", "database": "sales.corp"},
        ),
        # Teradata: comma-separated KEY=VALUE parameters after the host
        (
            "jdbc:teradata://td.corp/DATABASE=sales,USER=etl_bob,PASSWORD=Td-Secret-1",
            {"host": "td.corp", "database": "sales"},
        ),
        (
            "jdbc:teradata://td.corp/DBS_PORT=1025,DATABASE=sales",
            {"host": "td.corp", "port": "1025", "database": "sales"},
        ),
        ("jdbc:teradata://td.corp/USER=etl_bob,PASSWORD=Td-Secret-1", {"host": "td.corp"}),
        (
            "jdbc:teradata://td.corp/PASSWORD='a,DATABASE=b',DATABASE=sales",
            {"host": "td.corp", "database": "sales"},
        ),
        # DB2 and Informix: /DBNAME:property=value;...
        (
            "jdbc:db2://db2.corp:50000/SALES:user=bob;password=Pw1;",
            {"host": "db2.corp", "port": "50000", "database": "SALES"},
        ),
        (
            "jdbc:db2://db2.corp:50000/SALES:password=Pw1;",
            {"host": "db2.corp", "port": "50000", "database": "SALES"},
        ),
        (
            "jdbc:informix-sqli://ifx.corp:9088/stores:INFORMIXSERVER=ol_ifx;user=bob;password=Pw2",
            {"host": "ifx.corp", "port": "9088", "database": "stores"},
        ),
        (
            "jdbc:snowflake://acct.snowflakecomputing.com/?user=bob&password=Pw-9&db=AN",
            {"host": "acct.snowflakecomputing.com", "database": "AN"},
        ),
        (
            "jdbc:redshift://rs.abc.us-east-1.redshift.amazonaws.com:5439/dev?user=bob&password=Pw",
            {"host": "rs.abc.us-east-1.redshift.amazonaws.com", "port": "5439", "database": "dev"},
        ),
        # Not a host: a property list (Athena) or a key=value address (MySQL)
        ("jdbc:awsathena://AwsRegion=us-east-1;User=AKIA1;Password=Pw-9", {}),
        # Safety net: a "database" that is a parameter string is never kept
        ("jdbc:acme://h.corp/user:bob", {"host": "h.corp"}),
        ("jdbc:acme://h.corp/tenant=t1", {"host": "h.corp"}),
        ("jdbc:acme://h.corp/s@p", {"host": "h.corp"}),
        ("not a url", {}),
    ],
)
def test_parse_jdbc_url(url, expected):
    assert parse_jdbc_url(url) == expected


def test_jdbc_url_parameters_never_become_the_database():
    """Teradata and DB2 put the user name and password after the database: only the
    database name is kept."""
    routes = {
        NS + "db_connections": [
            (
                "warehouse",
                {
                    "connection_type": "teradata",
                    "identity": "reader",
                    "customizedJdbcUrl": "jdbc:teradata://td.corp/DATABASE=sales,"
                    "USER=etl_bob,PASSWORD=Td-Secret-1",
                },
            ),
            (
                "mainframe",
                {
                    "connection_type": "db2",
                    "identity": "reader",
                    "customizedJdbcUrl": "jdbc:db2://db2.corp:50000/SALES:user=bob;password=Pw1;",
                },
            ),
        ]
    }
    t = Mem({**ROUTES, **routes}, {})
    b = assemble(
        [{"id": "hf", "name": "hf", "kind": "splunkEnterprise"}], db_connect.extract(t, "hf")
    )
    dbs = {e["name"]: e["properties"] for e in b["entities"] if e["type"] == "dbConnection"}
    assert (dbs["warehouse"]["host"], dbs["warehouse"]["database"]) == ("td.corp", "sales")
    assert (dbs["mainframe"]["port"], dbs["mainframe"]["database"]) == ("50000", "SALES")
    text = str(b)
    for secret in ("Td-Secret-1", "etl_bob", "Pw1", "user=bob"):
        assert secret not in text


def test_custom_jdbc_url_gives_server_and_database_but_is_never_stored():
    dbs, b, _ = build()
    p = dbs["legacy"]["properties"]
    assert (p["host"], p["port"], p["database"], p["customJdbcUrl"]) == (
        "mssql.acme",
        "1433",
        "legacy",
        True,
    )
    text = str(b)
    assert SECRET not in text and "jdbc:" not in text and "svc_reader" not in text


def test_output_keeps_field_to_column_mappings():
    dbs, _, _ = build()
    assert dbs["fraud"]["properties"]["columnMappings"] == [
        {"field": "order_id", "column": "ORDER_ID"},
        {"field": "amount", "column": "AMOUNT"},
    ]


def test_missing_or_disabled_identity_and_connection_are_critical():
    dbs, _, _ = build()
    assert checks(dbs["reporting"])["dbMissing"] == (
        "critical",
        "Its identity retired does not exist, so DB Connect cannot connect",
    )
    assert checks(dbs["archive"])["dbMissing"][1] == "Its identity old is disabled"
    assert (
        checks(dbs["ghost"])["dbMissing"][1]
        == "Its connection nowhere does not exist, so it cannot run"
    )
    assert (
        checks(dbs["stale"])["dbMissing"][1] == "Its connection off is disabled, so it cannot run"
    )
    assert "dbMissing" not in checks(dbs["orders"])
    assert not checks(dbs["crm"])


def test_run_status_from_job_metrics():
    dbs, _, t = build()
    assert t.ran[0][0] == "dbx_job_metrics" and t.ran[0][2] == "-24h"
    u = dbs["orders"]["usage"]
    assert (u["dbRuns"], u["dbFailedRuns"], u["dbRowsRead"], u["dbLastStatus"]) == (
        288,
        0,
        5120,
        "COMPLETED",
    )
    assert u["lastUsed"] == "2026-11-25T22:00:00Z"
    assert "dbFailed" not in checks(dbs["orders"])
    assert checks(dbs["kpis"])["dbFailed"] == (
        "critical",
        "7 of 7 runs failed in the last 24h (last run: failed)",
    )
    assert checks(dbs["fraud"])["dbFailed"][0] == "warning"
    # enabled with no run while the log has runs: not running; disabled: nothing
    assert checks(dbs["idle"])["dbNotRunning"] == ("warning", "No runs recorded in the last 24h")
    assert "health" not in dbs["parked"]


def test_no_job_metrics_means_no_run_checks():
    dbs, _, _ = build(searches={})
    assert "dbRuns" not in (dbs["idle"].get("usage") or {})
    assert "dbNotRunning" not in checks(dbs["idle"])


def test_db_servers_from_connection_hosts():
    from pathlib import Path

    from delvecat_ingest.inapp import build_here
    from delvecat_ingest.redaction import PROFILES, redact_bundle
    from delvecat_ingest.transport import FixtureTransport

    fixture = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
    b = build_here(FixtureTransport(fixture), "acme")
    by_id = {e["id"]: e for e in b["entities"]}
    srv = by_id["acme:dbServer:mysql.internal.example"]
    assert srv["product"] == "dbConnect"
    assert srv["properties"] == {
        "host": "mysql.internal.example",
        "ports": ["3306"],
        "databaseTypes": ["mysql"],
        "connections": 1,
    }
    edges = {(x["from"], x["type"], x["to"]) for x in b["edges"]}
    assert ("acme:dbConnection:orders_mysql", "uses", srv["id"]) in edges
    # The public profile treats a database server's name as a host's.
    redact_bundle(b, PROFILES["public"], salt="s")
    servers = [e for e in b["entities"] if e["type"] == "dbServer"]
    assert servers and all(e["name"].startswith("host-") for e in servers)
    assert all("host" not in e["properties"] and "ports" not in e["properties"] for e in servers)
    assert "mysql.internal.example" not in str(b)
