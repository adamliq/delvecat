"""What each Build page part reads from Splunk, step by step: the REST endpoints it calls,
the searches it runs (with their SPL and time range), the local files it reads and the
kinds of objects it makes.

Worked out by replaying a whole build against the test fixtures with a transport that
notes every request and which part made it; a missing fixture answers as empty, so a
part's later requests are still made and noted. The web app's Test library shows the
result (``web/src/generated/buildParts.json``; ``python -m delvecat_ingest.parts_manifest``
writes it, and a test checks it is current).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "splunk-9.4-dev"
ACS_FIXTURE = FIXTURE.parent / "acs-sample"
OUT = Path(__file__).resolve().parents[3] / "web" / "src" / "generated" / "buildParts.json"
# index="os", sourcetype="acme:uf:splunkd": a per-object search's values (shown as {index}).
_OBJECT_VALUE = re.compile(r'\b(index|sourcetype|source|host)="(?:[^"\\]|\\.)*"')
_STEP = re.compile(r"^(?:splunk|products)\.([A-Za-z0-9]+)$")


def endpoint_name(path: str) -> str:
    """A request path as the endpoint it calls: the owner and app of /servicesNS/<owner>/<app>
    and the names of objects (an app, a search, a collection...) left out, so one row stands
    for every call to it."""
    p = re.sub(r"^[a-z]+://[^/]+", "", path, flags=re.IGNORECASE).split("?", 1)[0]
    parts = [unquote(s) for s in p.split("/") if s]
    if parts and parts[0].lower() == "servicesns":
        parts = ["services", "{owner}", "{app}", *parts[3:]] if len(parts) >= 3 else parts
    out = []
    for s in parts:
        # Object names: anything but a plain lower-case collection word (an id such as
        # ep-789xyz, a dotted dataset name, a file name) is an object's.
        plain = re.fullmatch(r"\{[a-z]+\}|[a-z][a-z0-9_:\-]*", s) and not re.search(r"-\d", s)
        out.append(s if plain else "{name}")
    return "/" + "/".join(out)


class _Noting:
    """A fixture transport that notes each request against the step running it."""

    def __init__(self, inner: FixtureTransport) -> None:
        self.inner = inner
        self.as_of = inner.as_of
        self.step = ""
        self.calls: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}

    def _note(self, kind: str, key: str, detail: dict[str, Any]) -> None:
        if not self.step:
            return
        self.calls.setdefault(self.step, {}).setdefault(
            (kind, key), {"kind": kind, "name": key, **detail}
        )

    def progress(self, label: str) -> None:
        m = _STEP.match(label)
        self.step = m.group(1) if m else ""

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        self._note("rest", endpoint_name(path), {})
        try:
            return self.inner.get(path, params)
        except EndpointNotFound:
            return {"entry": []}

    def get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        self._note("rest", endpoint_name(path), {"download": True})
        try:
            return self.inner.get_bytes(path, params)
        except EndpointNotFound:
            return b""

    def search(self, name: str, spl: str, earliest: str = "-24h", latest: str = "now") -> Any:
        # One search per object (fieldsummary/<sourcetype>): one row, its first SPL as the
        # example.
        key = name.split("/", 1)[0] + ("/{name}" if "/" in name else "")
        spl = " ".join(spl.split())
        if "/" in name:  # the object's own names are the fixtures', not part of the search
            spl = _OBJECT_VALUE.sub(lambda m: f'{m.group(1)}="{{{m.group(1)}}}"', spl)
        self._note("search", key, {"spl": spl, "earliest": earliest, "latest": latest})
        try:
            return self.inner.search(name, spl, earliest, latest)
        except EndpointNotFound:
            return []

    def search_in_app(
        self, app: str, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> Any:
        return self.search(name, spl, earliest, latest)

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        # Writes a part makes (the ACS part's token, made and deleted): noted with the method.
        name = re.sub(r"(/authorization/tokens/)[^/?]+", r"\1{user}", endpoint_name(path))
        self._note("rest", name, {"method": method.upper()} if method.upper() != "GET" else {})
        return self.inner.request(method, path, **kwargs)

    def acs(self, stack: str, token: str) -> Any:
        """The ACS client the acsAllowlists part uses: the ACS sample fixtures, its reads
        noted as the ACS addresses they are."""
        noting = self

        class _Acs:
            inner = FixtureTransport(ACS_FIXTURE)

            def request(self, method: str, path: str, **kwargs: Any) -> Any:
                name = re.sub(r"/access/[^/]+/", "/access/{feature}/", path)
                noting._note("rest", f"https://admin.splunk.com/{{stack}}/adminconfig/v2{name}", {})
                return self.inner.request(method, path, **kwargs)

        return _Acs()

    def read_file(self, path: str) -> bytes:
        # A file of the machine the build runs on, by the path it has there (the fixture's
        # copy is read).
        self._note("file", path, {})
        return self.inner.read_file(path)

    def list_files(self, pattern: str) -> list[str]:
        self._note("file", pattern, {})
        return self.inner.list_files(pattern)

    def parse_spl(self, app: str, spl: str) -> Any:
        return None


def _kind(entity_id: str) -> str:
    return entity_id.split(":", 2)[1] if entity_id.count(":") >= 2 else "?"


def _made(result: Any) -> dict[str, set[str]]:
    """What a result holds: kinds of objects (made, or added to), relationships, usage
    measurements and facts about the Splunk instance."""
    links = {f"{_kind(e['from'])} {e['type']} {_kind(e['to'])}" for e in result.edges}
    for r in result.refs:
        a, b = _kind(r.known), r.target.type
        links.add(f"{a} {r.edge_type} {b}" if r.known_is_from else f"{b} {r.edge_type} {a}")
    measures = {
        f"{k} (of {' or '.join(sorted(set(u.get('types') or ['?'])))})"
        for u in result.usage
        for k in (u.get("usage") or {})
    }
    return {
        "objects": {e["type"] for e in result.entities if e.get("type")},
        "links": links,
        "measures": measures,
        "instanceFacts": set(result.instance_facts),
    }


def _makes(part: str) -> dict[str, list[str]]:
    """What a part makes by itself: from a run of it with what it needs, less what those
    make alone."""
    from .connectors import splunk
    from .connectors.splunk.common import Options
    from .inapp import NEEDS, PRODUCTS

    t = FixtureTransport(FIXTURE)
    if part in PRODUCTS:
        made = _made(PRODUCTS[part](t, "acme"))
    else:
        acs = _Noting(FixtureTransport(FIXTURE))
        opts = Options(
            fields=True,
            usage=True,
            parser_assist=0,
            rsyslog=True,
            acs_allowlists=True,
            acs_subnets=[],
            acs_transport=acs.acs,
            search_concurrency=1,
        )
        needs = set(NEEDS.get(part, ()))
        made = _made(splunk.extract(t, "acme", opts, needs | {part}))
        if needs:
            alone = _made(splunk.extract(t, "acme", opts, needs))
            made = {k: v - alone[k] for k, v in made.items()}
    return {k: sorted(v) for k, v in made.items()}


def manifest() -> dict[str, Any]:
    from .inapp import PARTS, build_here

    t = _Noting(FixtureTransport(FIXTURE))
    build_here(
        t,
        "acme",
        "Acme",
        progress=t.progress,
        # One part at a time: each request is noted against the step that is running.
        search_concurrency=1,
        parts=set(PARTS),
        acs_subnets=[],
        acs_transport=t.acs,
    )
    parts: dict[str, Any] = {}
    for part in PARTS:
        steps = sorted(
            t.calls.get(part, {}).values(), key=lambda s: (s["kind"] != "rest", s["name"])
        )
        parts[part] = {"steps": steps, **_makes(part)}
    return {"parts": parts}


def main() -> int:
    text = json.dumps(manifest(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        return 0 if OUT.is_file() and OUT.read_text("utf-8") == text else 1
    OUT.write_text(text, "utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
