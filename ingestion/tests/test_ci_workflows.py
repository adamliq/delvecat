"""CI and release hardening: what the workflows must keep doing.

Actions are pinned to commit SHAs (a moved tag cannot change what runs, least of all in the
release job that publishes the packages admins install); Dependabot keeps those pins and the
dependencies current; the release publishes checksums and build provenance; the ingestion
tests run on both Pythons the Splunk app runs on, in parallel; the web job runs the dead
code check and the smoke test opens every route with the accessibility checks.
"""

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text("utf-8"))


def steps(job: dict) -> list:
    return job.get("steps") or []


def test_every_action_is_pinned_to_a_commit_sha_with_its_version_in_a_comment():
    assert WORKFLOWS
    for path in WORKFLOWS:
        for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
            m = re.search(r"\buses:\s*(\S+)(.*)$", line)
            if not m or m.group(1).startswith("./"):
                continue
            where = f"{path.name}:{n}"
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", m.group(1)), where
            # Dependabot updates the version in this comment along with the SHA.
            assert re.fullmatch(r"\s*#\s*v\d+(\.\d+)*\s*", m.group(2)), where


def test_dependabot_covers_actions_npm_and_uv():
    cfg = load(ROOT / ".github" / "dependabot.yml")
    got = {(u["package-ecosystem"], u["directory"]) for u in cfg["updates"]}
    assert got == {("github-actions", "/"), ("npm", "/web"), ("uv", "/ingestion")}
    assert all(u["schedule"]["interval"] for u in cfg["updates"])


def test_only_the_release_job_can_write_or_sign_and_it_publishes_checksums_and_provenance():
    for path in WORKFLOWS:
        for name, job in load(path)["jobs"].items():
            perms = job.get("permissions") or {}
            if path.name == "splunk-app.yml" and name == "release":
                continue
            if path.name == "pages.yml" and name == "deploy":
                continue  # GitHub Pages deploys with its own token (pages, id-token)
            assert "write" not in perms.values(), f"{path.name}:{name}"
        # Read-only at the top of every workflow: a job gets more only by asking for it.
        top = load(path).get("permissions") or {}
        assert "write" not in top.values(), path.name
    pages = load(ROOT / ".github" / "workflows" / "pages.yml")["jobs"]
    assert pages["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    assert pages["build"]["permissions"] == {"contents": "read", "pages": "read"}
    release = load(ROOT / ".github" / "workflows" / "splunk-app.yml")["jobs"]["release"]
    assert release["if"].startswith("startsWith(github.ref, 'refs/tags/v')")
    assert release["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    runs = "\n".join(s.get("run", "") for s in steps(release))
    assert "sha256sum delvecat-*.tgz delvecat-*.spl > SHA256SUMS" in runs
    assert "dist/SHA256SUMS" in runs.split("gh release create", 1)[1]
    attest = [s for s in steps(release) if "attest-build-provenance" in s.get("uses", "")]
    assert len(attest) == 1
    subjects = attest[0]["with"]["subject-path"].split()
    assert subjects == ["dist/delvecat-*.tgz", "dist/delvecat-*.spl"]
    # Checksums and provenance come before the release that publishes them.
    order = [s.get("name", "") for s in steps(release)]
    assert order.index("Checksums of the packages") < order.index("Publish the release")
    assert order.index("Build provenance of the packages") < order.index("Publish the release")


def test_ingestion_runs_on_python_39_and_313_in_parallel_and_type_checks():
    ci = load(ROOT / ".github" / "workflows" / "ci.yml")["jobs"]
    job = ci["ingestion"]
    assert job["strategy"]["matrix"]["python"] == ["3.9", "3.13"]
    assert job["env"]["UV_PYTHON"] == "${{ matrix.python }}"
    runs = [s.get("run", "") for s in steps(job)]
    assert "uv sync --locked --python ${{ matrix.python }}" in runs
    assert "uv run pytest -q -n auto" in runs
    mypy = [s for s in steps(job) if s.get("run") == "uv run mypy"]
    assert mypy and mypy[0]["if"] == "matrix.python == '3.13'"
    # The demo catalog the web and smoke jobs download is uploaded once.
    upload = [s for s in steps(job) if "upload-artifact" in s.get("uses", "")]
    assert len(upload) == 1 and upload[0]["if"] == "matrix.python == '3.13'"
    assert "ingestion-python39" not in ci
    for name in ("web", "smoke"):
        assert ci[name]["needs"] == "ingestion"


def test_pytest_xdist_and_mypy_are_dev_dependencies():
    text = (ROOT / "ingestion" / "pyproject.toml").read_text("utf-8")
    dev = text.split("[dependency-groups]", 1)[1].split("]", 1)[0]
    assert "pytest-xdist" in dev
    # mypy no longer runs on Python 3.9: installed only where it can run.
    assert re.search(r'"mypy[^"]*;\s*python_full_version >= \'3\.10\'"', dev)


def test_web_job_runs_knip_and_smoke_opens_every_route_with_axe():
    ci = load(ROOT / ".github" / "workflows" / "ci.yml")["jobs"]
    assert "npm run knip" in [s.get("run", "") for s in steps(ci["web"])]
    # Exports only tests use are caught too: production entries are marked in knip.json.
    assert "npm run knip -- --production" in [s.get("run", "") for s in steps(ci["web"])]
    knip = json.loads((ROOT / "web" / "knip.json").read_text())
    assert all(e.endswith("!") for e in knip["entry"] if e.startswith("src/"))
    pkg = (ROOT / "web" / "package.json").read_text("utf-8")
    for dep in ('"knip"', '"axe-core"'):
        assert dep in pkg
    smoke = (ROOT / "web" / "scripts" / "smoke.cjs").read_text("utf-8")
    assert 'require("./routes.cjs")' in smoke
    assert 'require.resolve("axe-core/axe.min.js")' in smoke
    # Condition waits, not fixed sleeps.
    assert "waitForTimeout" not in smoke
