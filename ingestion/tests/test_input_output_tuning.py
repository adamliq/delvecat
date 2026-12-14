"""What inputs read or skip, how they queue, and how tcpout groups balance and drop."""

from __future__ import annotations

from typing import Any

from delvecat_ingest.connectors import deployment_server as ds
from delvecat_ingest.connectors.splunk import data, outputs
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.data import input_tuning
from delvecat_ingest.connectors.splunk.outputs import group_tuning
from delvecat_ingest.health import _input_reading_checks, _output_drop_checks
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound


def _rest(answers: dict[str, list[tuple[str, dict[str, Any]]]]):
    class T:
        def get(self, path, params=None):
            if path not in answers:
                raise EndpointNotFound(path)
            return {"entry": [{"name": n, "content": c, "acl": {"app": "search"}}
                              for n, c in answers[path]]}  # fmt: skip

    return T()


def _props(out: ExtractResult) -> dict[str, dict[str, Any]]:
    return {e["name"]: e.get("properties") or {} for e in out.entities}


def test_input_tuning_by_kind_keeps_only_what_is_set():
    assert input_tuning("splunktcp", {"queueSize": "10MB", "persistentQueueSize": "1GB"}) == {
        "queueSize": "10MB",
        "persistentQueueSize": "1GB",
    }
    assert input_tuning("monitor", {"followTail": "1", "crcSalt": "<SOURCE>"}) == {
        "followTail": True,
        "crcSalt": "<SOURCE>",
    }
    assert input_tuning(
        "WinEventLog",
        {"current_only": "1", "start_from": "oldest", "evt_resolve_ad_obj": "0",
         "checkpointInterval": "5"},
    ) == {"currentOnly": True, "startFrom": "oldest", "evtResolveAdObj": False,
          "checkpointInterval": 5}  # fmt: skip
    assert input_tuning("monitor", {"queueSize": "10MB"}) == {}  # not a file setting
    assert input_tuning("udp", {}) == {}


def test_rest_and_conf_inputs_keep_tuning():
    t = _rest(
        {
            "/servicesNS/-/-/data/inputs/monitor": [
                ("/var/log/app.log", {"followTail": "1", "ignoreOlderThan": "7d"})
            ],
            "/servicesNS/-/-/data/inputs/tcp/cooked": [("9997", {"queueSize": "5MB"})],
            "/servicesNS/-/-/configs/conf-inputs": [
                ("WinEventLog://Security", {"current_only": "1", "evt_resolve_ad_obj": "1"}),
                ("splunktcp://9997", {"persistentQueueSize": "2GB"}),
            ],
        }
    )
    out = ExtractResult()
    ctx = Ctx(t, "acme")
    data.extract_inputs(ctx, out)
    data.extract_conf_inputs(ctx, out)
    p = _props(out)
    mon = next(v for k, v in p.items() if "app.log" in k)
    assert (mon["followTail"], mon["ignoreOlderThan"]) == (True, "7d")
    assert p["splunktcp://9997"]["queueSize"] == "5MB"
    win = next(v for k, v in p.items() if "Security" in k)
    assert (win["currentOnly"], win["evtResolveAdObj"]) == (True, True)


def test_tcpout_group_tuning_falls_back_to_tcpout():
    top = {"maxQueueSize": "auto", "dropEventsOnQueueFull": "10", "sendCookedData": "false"}
    assert group_tuning({"autoLBFrequency": "30", "forceTimebasedAutoLB": "true"}, top) == {
        "autoLBFrequency": 30,
        "forceTimebasedAutoLB": True,
        "maxQueueSize": "auto",
        "dropEventsOnQueueFull": 10,
        "sendsRaw": True,
    }
    # The group's own value wins; cooked data (Splunk's default) is not flagged.
    assert (
        group_tuning({"dropEventsOnQueueFull": "-1", "sendCookedData": "true"}, top)[
            "dropEventsOnQueueFull"
        ]
        == -1
    )
    assert "sendsRaw" not in group_tuning({"sendCookedData": "true"}, {})
    assert group_tuning({}, {}) == {}


def test_rest_outputs_keep_group_tuning():
    t = _rest(
        {
            "/servicesNS/-/-/configs/conf-outputs": [
                ("tcpout", {"dropEventsOnQueueFull": "0"}),
                ("tcpout:a", {"server": "i:9997", "autoLBFrequency": "60"}),
            ]
        }
    )
    out = ExtractResult()
    outputs.extract_outputs(Ctx(t, "acme"), out)
    a = _props(out)["tcpout:a"]
    assert (a["autoLBFrequency"], a["dropEventsOnQueueFull"]) == (60, 0)


def _write(root, app, name, text):
    d = root / app / "local"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.conf").write_text(text)


def test_deployment_apps_keep_tuning(tmp_path):
    _write(
        tmp_path,
        "org_inputs",
        "inputs",
        "[monitor:///var/log]\nfollowTail = 1\ninitCrcLength = 1024\n\n"
        "[WinEventLog://Security]\ncurrent_only = 1\ncheckpointInterval = 10\n\n"
        "[splunktcp://9997]\nqueueSize = 10MB\n",
    )
    _write(
        tmp_path,
        "org_out",
        "outputs",
        "[tcpout]\nsendCookedData = false\n\n[tcpout:a]\nserver = i:9997\n"
        "dropEventsOnQueueFull = 5\n\n[syslog:s]\nserver = s:514\n",
    )
    p = _props(ds.extract(_rest({}), "ds", tmp_path))
    assert (p["org_inputs:monitor:///var/log"]["followTail"],
            p["org_inputs:monitor:///var/log"]["initCrcLength"]) == (True, 1024)  # fmt: skip
    win = p["org_inputs:WinEventLog://Security"]
    assert (win["currentOnly"], win["checkpointInterval"]) == (True, 10)
    assert p["org_inputs:splunktcp://9997"]["queueSize"] == "10MB"
    a = p["org_out:tcpout:a"]
    assert (a["dropEventsOnQueueFull"], a["sendsRaw"]) == (5, True)
    assert "dropEventsOnQueueFull" not in p["org_out:syslog:s"]


def _checks(fn, props):
    out: list[dict[str, str]] = []
    fn({"properties": props}, out)
    return [(c["check"], c["message"]) for c in out]


def test_reading_and_dropping_findings():
    assert [i for i, _ in _checks(_input_reading_checks, {"followTail": True})] == [
        "inputSkipsData"
    ]
    assert [i for i, _ in _checks(_input_reading_checks, {"currentOnly": True,
                                                          "evtResolveAdObj": True})] == [
        "inputSkipsData", "winEventAdLookup"]  # fmt: skip
    assert _checks(_input_reading_checks, {"followTail": False, "currentOnly": False}) == []
    assert _checks(_output_drop_checks, {"dropEventsOnQueueFull": -1}) == []
    assert _checks(_output_drop_checks, {}) == []
    (only,) = _checks(_output_drop_checks, {"dropEventsOnQueueFull": 0})
    assert only[0] == "outputDropsEvents" and "at all" in only[1]
    (only,) = _checks(_output_drop_checks, {"dropEventsOnQueueFull": 30})
    assert "30 seconds" in only[1]
