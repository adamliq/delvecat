"""The usage and health searches run a few at a time, with the same catalog as one by one."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from delvecat_ingest.connectors import splunk
from delvecat_ingest.connectors.splunk import run_extractors
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _without_times(result: ExtractResult) -> str:
    reports = [{k: v for k, v in r.items() if k != "durationSecs"} for r in result.reports]
    return json.dumps(
        [result.entities, result.edges, [vars(r) for r in result.refs], reports,
         result.instance_facts, result.usage, result.adhoc_searches],
        sort_keys=True, default=str,
    )  # fmt: skip


def test_same_catalog_one_at_a_time_or_several():
    one = splunk.extract(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=1))
    four = splunk.extract(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=4))
    assert _without_times(one) == _without_times(four)
    # HEC's settings (an earlier part) and its use (a usage search) end up together.
    hec = four.instance_facts["properties"]["httpEventCollector"]
    assert "port" in hec and "totals" in hec


def _sleeper(name: str, running: list[int], peak: list[int], lock: threading.Lock):
    def run(ctx: Ctx, out: ExtractResult) -> int:
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        out.usage.append({"name": name})
        out.instance_facts.setdefault("properties", {}).setdefault("shared", {})[name] = 1
        with lock:
            running[0] -= 1
        return 1

    return run


def _batch(n: int):
    running, peak, lock = [0], [0], threading.Lock()
    fns = {f"u{i}": _sleeper(f"u{i}", running, peak, lock) for i in range(n)}
    return fns, peak


def test_at_most_the_limit_at_once_and_results_in_order():
    fns, peak = _batch(6)
    out = ExtractResult()
    out.instance_facts["properties"] = {"shared": {"before": 1}}
    run_extractors(Ctx(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=2)),
                   fns, "splunk", out, frozenset(fns))  # fmt: skip
    assert peak[0] == 2
    assert [u["name"] for u in out.usage] == list(fns)
    assert [r["connector"] for r in out.reports] == [f"splunk.{k}" for k in fns]
    assert all(r["status"] == "ok" and "durationSecs" in r for r in out.reports)
    # A nested property an earlier part started is added to, not replaced.
    assert out.instance_facts["properties"]["shared"] == {"before": 1, **{k: 1 for k in fns}}


def test_one_means_one_after_another_and_others_stay_in_turn():
    fns, peak = _batch(3)
    out = ExtractResult()
    ctx = Ctx(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=1))
    run_extractors(ctx, fns, "splunk", out, frozenset(fns))
    assert peak[0] == 1
    fns, peak = _batch(3)
    # Not named as independent: one after another whatever the limit.
    run_extractors(Ctx(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=3)),
                   fns, "splunk", ExtractResult())  # fmt: skip
    assert peak[0] == 1


def test_a_failing_search_is_reported_and_the_rest_run():
    def broken(ctx: Ctx, out: ExtractResult) -> int:
        raise RuntimeError("boom")

    fns, _ = _batch(3)
    fns = {"u0": fns["u0"], "bad": broken, "u2": fns["u2"]}
    out = ExtractResult()
    run_extractors(Ctx(FixtureTransport(FIXTURE), "acme", Options(search_concurrency=3)),
                   fns, "splunk", out, frozenset(fns))  # fmt: skip
    assert [r["status"] for r in out.reports] == ["ok", "failed", "ok"]
    assert "boom" in out.reports[1]["message"]


def test_a_stopped_build_stops_the_batch():
    """The Splunk app's progress callback raises when the build was cancelled."""

    class Stopped(RuntimeError):
        pass

    calls: list[str] = []

    def progress(step: str) -> None:
        calls.append(step)
        if step.endswith("u1"):
            raise Stopped(step)

    fns, _ = _batch(8)
    out = ExtractResult()
    opts = Options(search_concurrency=2, progress=progress)
    with pytest.raises(Stopped):
        run_extractors(Ctx(FixtureTransport(FIXTURE), "acme", opts), fns, "splunk", out,
                       frozenset(fns))  # fmt: skip
    assert len(calls) < len(fns)  # the ones not started never ran
    assert not out.usage  # nothing half-merged
