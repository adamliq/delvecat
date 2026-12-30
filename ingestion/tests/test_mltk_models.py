"""MLTK models: the build part, the SPL lineage of fit / apply / summary, the models a search
trains with no file yet, the checks, and what a public catalog keeps of them."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from delvecat_ingest import mltk
from delvecat_ingest.bundle import assemble, validate
from delvecat_ingest.connectors.splunk import EXTRACTORS, extract, mltk_models
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.spl import analyze
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
NOW = datetime(2026, 11, 6, 8, 0, tzinfo=timezone.utc)
PARTS = {"apps", "users", "savedSearches", "lookupFiles", "mltkModels"}


def _build(transport=None, only=PARTS):
    out = extract(transport or FixtureTransport(FIXTURE), "acme", Options(usage=False), only=only)
    return assemble([{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}], out, NOW)


def _by_name(b, type_):
    return {e["name"]: e for e in b["entities"] if e["type"] == type_}


def _checks(e):
    return {c["check"]: c for c in (e.get("health") or {}).get("checks", [])}


def _edges(b):
    from delvecat_ingest.bundle import expand_edges

    return b["edges"] or expand_edges(b["edgeTable"])


def test_model_file_names_and_spl_names():
    assert mltk.model_of_file("__mlspl_churn.mlmodel") == "churn"
    assert mltk.model_of_file("__mlspl_a.b-c_1.mlmodel") == "a.b-c_1"
    for other in ("churn.csv", "__mlspl_.mlmodel", "__mlspl_.csv", None, 3, "__mlspl_a b.mlmodel"):
        assert mltk.model_of_file(other) is None
    assert mltk.model_name("app:churn") == "churn" and mltk.model_name('"churn"') == "churn"
    assert mltk.model_name("$model$") is None and mltk.model_name("") is None


def test_spl_fit_apply_summary_are_lineage():
    refs = analyze(
        "index=a | fit LogisticRegression bad from x y into app:churn | apply other as p"
        " | summary third"
    ).refs
    # app: (the app-shared model) stays on the reference: the resolver tells them apart
    assert ("writes", "mltkModel", "app:churn", False) in refs
    assert ("reads", "mltkModel", "other", False) in refs
    assert ("uses", "mltkModel", "third", False) in refs
    # fit without into saves nothing; a $token$ model is not a name
    assert not [r for r in analyze("index=a | fit KMeans k=3 x y").refs if r[1] == "mltkModel"]
    assert not [r for r in analyze("| apply $model$").refs if r[1] == "mltkModel"]
    assert mltk.algorithms_trained("x | fit DensityFunction count by user into app:m") == {
        "m": "DensityFunction"
    }
    # the word after the last into names the model
    assert mltk.fit_target("KMeans x from into into m") == ("KMeans", "m")
    assert mltk.fit_target("KMeans x into") == ("KMeans", None)


def test_part_reads_rest_and_model_files_names_and_metadata_only():
    out = ExtractResult()
    ctx = Ctx(FixtureTransport(FIXTURE), "acme", Options())
    assert mltk_models.extract_mltk_models(ctx, out) == 4
    models = {e["name"]: e for e in out.entities}
    assert set(models) == {"login_anomaly_model", "churn_2025", "test_kmeans", "phishing_url_onnx"}
    assert models["phishing_url_onnx"]["properties"]["modelType"] == "onnx"
    # MLTK's REST names the algorithm; only it is kept of the model's settings
    # (added to the model file's object: its app, owner and sharing are the file's)
    assert models["login_anomaly_model"]["properties"] == {
        "source": "lookupFile",
        "file": "__mlspl_login_anomaly_model.mlmodel",
        "algorithm": "DensityFunction",
        "modelType": "mlspl",
    }
    private = models["test_kmeans"]
    assert private["sharing"] == "user" and private["owner"] == "jlee"
    assert private["id"] == "acme:mltkModel:search/@jlee/test_kmeans"
    assert private["properties"] == {"source": "lookupFile", "file": "__mlspl_test_kmeans.mlmodel"}
    text = json.dumps(out.entities)
    for kept_out in ("/opt/splunk", "threshold", "feature_variables", "churned", "tenure"):
        assert kept_out not in text
    # The lookup part leaves the model files to this part.
    lookups = ExtractResult()
    EXTRACTORS["lookupFiles"](ctx, lookups)
    assert not [e for e in lookups.entities if "mlmodel" in e["name"]]


class _Answers:
    """Each path answers as given: a body, or an exception to raise."""

    def __init__(self, answers):
        self.answers = answers
        self.paths: list[str] = []

    def get(self, path, params=None):
        self.paths.append(path)
        a = self.answers.get(path, EndpointNotFound(path))
        if isinstance(a, Exception):
            raise a
        return a


def test_no_mltk_is_skipped_quietly():
    for refused in (EndpointNotFound("x"), EndpointForbidden("x")):
        t = _Answers({mltk_models.MODELS: refused, mltk_models.LOOKUP_FILES: refused})
        b = _build(t, only={"mltkModels"})
        (r,) = [r for r in b["ingestionReport"] if r["connector"] == "splunk.mltkModels"]
        assert r["status"] == "skipped"
    # No REST endpoint (an older MLTK): the model files are enough.
    t = _Answers(
        {
            mltk_models.MODELS: EndpointNotFound("x"),
            mltk_models.LOOKUP_FILES: {
                "entry": [
                    {"name": "__mlspl_m.mlmodel", "acl": {"app": "search", "sharing": "app"}},
                    {"name": "notes.csv", "acl": {"app": "search", "sharing": "app"}},
                ]
            },
        }
    )
    out = ExtractResult()
    assert mltk_models.extract_mltk_models(Ctx(t, "s", Options()), out) == 1
    assert all(
        p.startswith("/servicesNS/") or p == "/services/authentication/current-context"
        for p in t.paths
    )  # GET only, read endpoints


def test_build_links_trainers_and_appliers_and_checks():
    b = _build()
    validate(b)
    models = _by_name(b, "mltkModel")
    searches = _by_name(b, "savedSearch")
    edges = _edges(b)

    def linked(model, type_):
        return {
            next(e["name"] for e in b["entities"] if e["id"] == x["from"])
            for x in edges
            if x["to"] == models[model]["id"] and x["type"] == type_
        }

    assert linked("login_anomaly_model", "writes") == {"ML - Train login anomaly model"}
    assert linked("login_anomaly_model", "reads") == {"ML - Login anomalies"}
    # Trained by a search, no model file yet: an object of its own, applied and summarized.
    rt = models["web_rt_model"]
    assert rt["properties"] == {"source": "trainingSearch", "algorithm": "LinearRegression"}
    assert rt["sharing"] == "app" and rt["id"] == "acme:mltkModel:acme_secops/web_rt_model"
    assert linked("web_rt_model", "reads") == {"ML - Web response time outliers"}
    assert linked("web_rt_model", "uses") == {"ML - Web response time model summary"}
    assert "mltkModelMissing" not in _checks(searches["ML - Web response time outliers"])
    # Applies a model nothing trains and no file is there for.
    missing = _checks(searches["ML - License usage forecast"])["mltkModelMissing"]
    assert missing["status"] == "warning" and "license_forecast_model" in missing["message"]
    # Its training search is disabled while an enabled search applies it.
    stale = _checks(models["login_anomaly_model"])["mltkModelStale"]
    assert "ML - Train login anomaly model" in stale["message"]
    assert "ML - Login anomalies" in stale["message"]
    # Applied by nothing: not judged unused without the usage data (ad-hoc searches).
    assert "unused" not in (models["churn_2025"].get("usage") or {})
    assert not _checks(models["churn_2025"])


def test_unused_needs_usage_and_counts_adhoc_searches():
    out = extract(
        FixtureTransport(FIXTURE),
        "acme",
        Options(usage=True),
        only=PARTS | {"usageSavedSearches", "usageAdhocSearches"},
    )
    b = assemble([{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}], out, NOW)
    models = _by_name(b, "mltkModel")
    assert models["churn_2025"]["usage"]["unused"] is True
    assert "unused" not in (models["login_anomaly_model"].get("usage") or {})
    # A model applied only at the search bar (not among the ad-hoc search objects).
    from delvecat_ingest.health import apply_usage, mark_unused

    m = {"id": "i:mltkModel:a/m", "type": "mltkModel", "name": "m", "app": "a", "sharing": "app"}
    p = {
        "id": "i:mltkModel:a/@bob/p",
        "type": "mltkModel",
        "name": "p",
        "app": "a",
        "sharing": "user",
        "owner": "bob",
    }
    rows = [
        {"search": "index=x | apply m", "runs": 3, "app": "a"},
        {"search": "index=x | apply p", "runs": 2, "app": "a"},  # who ran it: unknown
    ]
    apply_usage([m, p], [], rows)
    assert m["usage"]["adhocSearches"] == 3 and p["usage"]["adhocSearches"] == 2
    assert mark_unused([m, p], [], {"usageAdhocSearches"}) == 0
    assert "unused" not in m["usage"] and "unused" not in p["usage"]


def test_references_not_judged_where_models_were_not_listed():
    b = _build(only=PARTS - {"mltkModels"})
    searches = _by_name(b, "savedSearch")
    assert "mltkModelMissing" not in _checks(searches["ML - License usage forecast"])
    assert "mltkModel:license_forecast_model" not in (
        searches["ML - License usage forecast"].get("lineage") or {}
    ).get("unresolved", [])
    # A model a search trains is still known.
    assert "web_rt_model" in _by_name(b, "mltkModel")


def test_stale_needs_every_trainer_disabled_and_an_enabled_applier():
    def ent(id_, type_="savedSearch", disabled=False):
        return {"id": id_, "type": type_, "name": id_, "disabled": disabled}

    m = ent("m", "mltkModel")
    train_off, train_on, apply_on = ent("t1", disabled=True), ent("t2"), ent("a1")
    w = lambda f: {"from": f, "to": "m", "type": "writes"}  # noqa: E731
    r = {"from": "a1", "to": "m", "type": "reads"}
    assert "m" in mltk.model_checks([m, train_off, apply_on], [w("t1"), r])
    assert "m" not in mltk.model_checks([m, train_off, train_on, apply_on], [w("t1"), w("t2"), r])
    off_apply = ent("a1", disabled=True)
    assert "m" not in mltk.model_checks([m, train_off, off_apply], [w("t1"), r])
    assert "m" not in mltk.model_checks([m, apply_on], [r])  # nothing trains it: not stale


def test_public_catalog_keeps_no_people():
    b = _build()
    redact_bundle(b, load_profile("public"), salt="s")
    models = [e for e in b["entities"] if e["type"] == "mltkModel"]
    text = json.dumps(models)
    assert "jlee" not in text and "/opt/splunk" not in text
    private = next(e for e in models if e.get("sharing") == "user")
    assert private["owner"].startswith("user-") and "/@user-" in private["id"]


# --- visibility, trainers and the searches that apply models (synthetic catalogs) ----------


def _ko(type_, name, app, search=None, owner="nobody", sharing="app", disabled=False, **kw):
    from delvecat_ingest.model import fqn

    e = {
        "id": fqn("i", type_, name, app=app, owner=owner, sharing=sharing),
        "type": type_,
        "name": name,
        "instance": "i",
        "app": app,
        "owner": owner,
        "sharing": sharing,
        "disabled": disabled,
        "properties": dict(kw.get("properties") or {}),
    }
    if search is not None:
        e["properties"]["search"] = search
    return e


def _model(name, app, owner="nobody", sharing="app"):
    return _ko("mltkModel", name, app, owner=owner, sharing=sharing)


def _pipeline(entities):
    """What the build does with SPL references to models: lineage, resolution, models
    trained with no file, broken references and the checks."""
    from delvecat_ingest.lineage import derive, record_unresolved
    from delvecat_ingest.resolve import Resolver

    refs = derive(entities)
    edges, unresolved = Resolver(entities).resolve(refs)
    made, more, unresolved = mltk.runtime_models(entities, unresolved, True)
    entities.extend(made)
    edges.extend(more)
    record_unresolved({e["id"]: e for e in entities}, unresolved)
    return edges, mltk.model_checks(entities, edges)


def _targets(edges, from_id, type_="reads"):
    return {x["to"] for x in edges if x["from"] == from_id and x["type"] == type_}


def test_private_and_other_app_models_are_not_seen():
    jlee = _model("km", "search", owner="jlee", sharing="user")
    other_app = _model("shared_elsewhere", "acme_web")
    glob = _model("everywhere", "acme_web", sharing="global")
    bob = _ko("savedSearch", "bob apply", "acme_secops", "index=a | apply km", owner="bob")
    bob2 = _ko("savedSearch", "bob other", "acme_secops", "| apply app:shared_elsewhere")
    bob3 = _ko("savedSearch", "bob global", "acme_secops", "| apply everywhere", owner="bob")
    jlee_s = _ko("savedSearch", "jlee apply", "search", "| apply km", owner="jlee")
    jlee_app = _ko("savedSearch", "jlee app:", "search", "| apply app:km", owner="jlee")
    edges, checks = _pipeline([jlee, other_app, glob, bob, bob2, bob3, jlee_s, jlee_app])
    assert not _targets(edges, bob["id"])
    assert "km" in checks[bob["id"]][0]["message"]
    assert not _targets(edges, bob2["id"]) and bob2["id"] in checks
    assert _targets(edges, bob3["id"]) == {glob["id"]}  # globally shared: seen everywhere
    assert _targets(edges, jlee_s["id"]) == {jlee["id"]}  # her own private model
    # app: finds only the app-shared one, never her private one
    assert not _targets(edges, jlee_app["id"]) and jlee_app["id"] in checks


def test_private_first_then_app_shared():
    mine = _model("m", "a", owner="bob", sharing="user")
    shared = _model("m", "a")
    s1 = _ko("savedSearch", "s1", "a", "| apply m", owner="bob")
    s2 = _ko("savedSearch", "s2", "a", "| apply m", owner="eve")
    s3 = _ko("savedSearch", "s3", "a", "| apply app:m", owner="bob")
    edges, _ = _pipeline([mine, shared, s1, s2, s3])
    assert _targets(edges, s1["id"]) == {mine["id"]}
    assert _targets(edges, s2["id"]) == {shared["id"]}
    assert _targets(edges, s3["id"]) == {shared["id"]}


def test_models_trained_with_no_file_are_saved_where_fit_saves_them():
    t_bob = _ko("savedSearch", "t bob", "a", "x | fit KMeans k=2 v into m", owner="bob")
    t_eve = _ko("savedSearch", "t eve", "a", "x | fit KMeans k=3 v into m", owner="eve")
    t_app = _ko("savedSearch", "t app", "a", "x | fit LinearRegression y from v into app:n")
    a_bob = _ko("savedSearch", "a bob", "a", "x | apply m", owner="bob")
    a_joe = _ko("savedSearch", "a joe", "a", "x | apply m", owner="joe")
    a_n = _ko("savedSearch", "a n", "a", "x | apply n", owner="joe")
    entities = [t_bob, t_eve, t_app, a_bob, a_joe, a_n]
    edges, checks = _pipeline(entities)
    made = {e["id"]: e for e in entities if e["type"] == "mltkModel"}
    # two users who each train a private m: two models
    assert set(made) == {"i:mltkModel:a/@bob/m", "i:mltkModel:a/@eve/m", "i:mltkModel:a/n"}
    assert made["i:mltkModel:a/@bob/m"]["owner"] == "bob"
    assert made["i:mltkModel:a/n"]["sharing"] == "app"
    assert _targets(edges, a_bob["id"]) == {"i:mltkModel:a/@bob/m"}
    assert not _targets(edges, a_joe["id"]) and a_joe["id"] in checks  # not his model
    assert _targets(edges, a_n["id"]) == {"i:mltkModel:a/n"}


def test_a_disabled_trainer_with_no_file_trains_nothing():
    off = _ko("savedSearch", "train", "a", "x | fit KMeans v into app:m", disabled=True)
    use = _ko("savedSearch", "use", "a", "x | apply m")
    det = _ko("correlationSearch", "det", "a", "x | apply app:m")
    entities = [off, use, det]
    edges, checks = _pipeline(entities)
    assert not [e for e in entities if e["type"] == "mltkModel"]
    (c,) = checks[use["id"]]
    assert c["check"] == "mltkModelMissing" and c["status"] == "warning"
    (c,) = checks[det["id"]]
    assert c["check"] == "mltkModelMissing" and c["status"] == "critical"
    assert not [k for k, v in checks.items() for x in v if x["check"] == "mltkModelStale"]


def test_fit_and_apply_in_macros_and_subsearches():
    train_macro = _ko(
        "macro",
        "train_m",
        "a",
        properties={"definition": "fit RandomForestClassifier y from v into app:m"},
    )
    apply_macro = _ko("macro", "apply_m", "a", properties={"definition": "apply app:m"})
    t = _ko("savedSearch", "t", "a", "x | `train_m`")
    u = _ko("savedSearch", "u", "a", "x | `apply_m` | stats count")
    sub = _ko("savedSearch", "sub", "a", "x [ search y | apply app:m | fields k ]")
    entities = [train_macro, apply_macro, t, u, sub]
    edges, checks = _pipeline(entities)
    (m,) = [e for e in entities if e["type"] == "mltkModel"]
    assert m["properties"]["algorithm"] == "RandomForestClassifier"
    assert _targets(edges, t["id"], "writes") == {m["id"]}
    assert _targets(edges, u["id"]) == {m["id"]}
    assert _targets(edges, sub["id"]) == {m["id"]}
    assert not checks.get(u["id"]) and not checks.get(sub["id"])
    # a file's model with no algorithm takes its training search's (macros expanded)
    filed = _model("f", "a")
    t2 = _ko("savedSearch", "t2", "a", "x | `train_f`")
    mac = _ko("macro", "train_f", "a", properties={"definition": "fit KMeans k=4 v into app:f"})
    entities = [filed, t2, mac]
    edges, _ = _pipeline(entities)
    mltk.fill_algorithms(entities, edges)
    assert filed["properties"]["algorithm"] == "KMeans"


def test_dashboards_apply_models():
    b = _build(only=PARTS | {"dashboards"})
    dash = next(
        e for e in b["entities"] if e["id"] == "acme:dashboard:acme_secops/ml_login_anomalies"
    )
    model = _by_name(b, "mltkModel")["login_anomaly_model"]
    assert {x["to"] for x in _edges(b) if x["from"] == dash["id"] and x["type"] == "reads"} >= {
        model["id"]
    }
    assert "mltkModelMissing" not in _checks(dash)


def test_rest_refused_with_files_present_is_still_listed():
    files = json.loads((FIXTURE / "servicesNS/-/-/data/lookup-table-files.json").read_text())
    t = _Answers({mltk_models.MODELS: EndpointForbidden("x"), mltk_models.LOOKUP_FILES: files})
    b = _build(t, only={"mltkModels"})
    (r,) = [r for r in b["ingestionReport"] if r["connector"] == "splunk.mltkModels"]
    assert r["status"] in ("ok", "partial")
    assert set(_by_name(b, "mltkModel")) == {"login_anomaly_model", "churn_2025", "test_kmeans"}


def test_rest_entry_in_another_app_adds_no_second_model():
    files = {"entry": [{"name": "__mlspl_m.mlmodel", "acl": {"app": "search", "sharing": "app"}}]}
    rest = {
        "entry": [
            {
                "name": "m",
                "acl": {"app": "Splunk_ML_Toolkit", "sharing": "app"},
                "content": {"type": "KMeans"},
            },
            {"name": "only_rest", "acl": {"app": "search", "sharing": "app"}, "content": {}},
        ]
    }
    t = _Answers({mltk_models.MODELS: rest, mltk_models.LOOKUP_FILES: files})
    out = ExtractResult()
    assert mltk_models.extract_mltk_models(Ctx(t, "s", Options()), out) == 2
    by = {e["name"]: e for e in out.entities}
    assert by["m"]["app"] == "search"
    assert by["m"]["properties"] == {
        "source": "lookupFile",
        "file": "__mlspl_m.mlmodel",
        "algorithm": "KMeans",
    }
    assert by["only_rest"]["properties"] == {"source": "mltkRest"}


def test_list_models_is_asked_as_the_build_user():
    files = {"entry": [{"name": "__mlspl_m.mlmodel", "acl": {"app": "search", "sharing": "app"}}]}
    path = mltk_models.MODELS_TEMPLATE.format(user="svc%20build")
    rest = {
        "entry": [
            {"name": "m", "acl": {"app": "search", "sharing": "app"}, "content": {"algo": "KMeans"}}
        ]
    }
    t = _Answers(
        {
            "/services/authentication/current-context": {
                "entry": [{"name": "svc build", "content": {"username": "svc build"}}]
            },
            path: rest,
            mltk_models.LOOKUP_FILES: files,
        }
    )
    b = _build(t, only={"mltkModels"})
    assert path in t.paths
    (m,) = [e for e in b["entities"] if e["type"] == "mltkModel"]
    assert m["properties"]["algorithm"] == "KMeans"


def test_list_models_plain_list_answer():
    t = _Answers(
        {
            mltk_models.MODELS: [
                {
                    "name": "only_rest",
                    "app": "search",
                    "owner": "nobody",
                    "sharing": "app",
                    "algo": "LinearRegression",
                }
            ],
            mltk_models.LOOKUP_FILES: {"entry": []},
        }
    )
    b = _build(t, only={"mltkModels"})
    (m,) = [e for e in b["entities"] if e["type"] == "mltkModel"]
    assert m["name"] == "only_rest" and m["properties"]["algorithm"] == "LinearRegression"


# MLTK's list_models reply, as a real install gives it (names changed).
_LIST_MODELS = {
    "origin": "https://localhost:8089/servicesNS/admin/Splunk_ML_Toolkit/mltk/list_models",
    "entry": [
        {
            "name": "rf_model",
            "acl": {"app": "Splunk_ML_Toolkit", "owner": "admin", "sharing": "app"},
            "content": {
                "algorithm": "RandomForestClassifier",
                "model_name": "rf_model",
                "model_type": "mlspl",
                "features": ["feature1", "feature2"],
                "target": "label",
                "owner": "admin",
                "app": "Splunk_ML_Toolkit",
                "sharing": "app",
                "file": "__mlspl_rf_model.csv",
            },
        },
        {
            "name": "onnx_model",
            "acl": {"app": "Splunk_ML_Toolkit", "owner": "admin", "sharing": "user"},
            "content": {
                "algorithm": "ONNX",
                "model_name": "onnx_model",
                "model_type": "onnx",
                "file": "__mlspl_onnx_model.onnx.mlmodel",
                "owner": "admin",
            },
        },
    ],
    "paging": {"total": 2, "perPage": 30, "offset": 0},
}


def test_model_files_of_every_kind():
    assert mltk.model_of_file("__mlspl_m.mlmodel") == "m"
    assert mltk.model_of_file("__mlspl_onnx_model.onnx.mlmodel") == "onnx_model"
    assert mltk.model_of_file("__mlspl_rf_model.csv") == "rf_model"
    assert mltk.model_of_file("lookup.csv") is None


def test_real_list_models_reply():
    path = mltk_models.MODELS_TEMPLATE.format(user="admin")
    files = {
        "entry": [
            {
                "name": "__mlspl_rf_model.csv",
                "acl": {"app": "Splunk_ML_Toolkit", "owner": "admin", "sharing": "app"},
            },
            {
                "name": "__mlspl_onnx_model.onnx.mlmodel",
                "acl": {"app": "Splunk_ML_Toolkit", "owner": "admin", "sharing": "user"},
            },
        ]
    }
    t = _Answers(
        {
            "/services/authentication/current-context": {
                "entry": [{"name": "admin", "content": {"username": "admin"}}]
            },
            path: _LIST_MODELS,
            mltk_models.LOOKUP_FILES: files,
        }
    )
    b = _build(t, only={"mltkModels", "lookupFiles"})
    models = {e["name"]: e for e in b["entities"] if e["type"] == "mltkModel"}
    assert set(models) == {"rf_model", "onnx_model"}  # one each: the file and the REST entry merge
    assert models["rf_model"]["properties"]["algorithm"] == "RandomForestClassifier"
    assert models["rf_model"]["properties"]["modelType"] == "mlspl"
    assert models["onnx_model"]["properties"]["modelType"] == "onnx"
    text = json.dumps(list(models.values()))
    assert "feature1" not in text and "label" not in text  # features and target are not kept
    # Model files are models, not lookups.
    assert not [e for e in b["entities"] if e["type"] == "lookup" and "mlspl" in e["name"]]
