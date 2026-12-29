"""The type check's baseline (pyproject.toml) only shrinks.

Every module it lists must exist and must still have type errors: once one checks clean it
leaves the list, so it is checked from then on. Every module not listed checks clean (CI runs
``uv run mypy``; this runs it too where mypy is installed, Python 3.10 and later).
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = (ROOT / "pyproject.toml").read_text("utf-8")


def baseline() -> list:
    # Read without tomllib (Python 3.11 on): the block after the baseline's comment.
    block = PYPROJECT.split("# Baseline:", 1)[1]
    listed = block.split("module = [", 1)[1].split("]", 1)[0]
    assert "ignore_errors = true" in block
    return re.findall(r'"([\w.]+)"', listed)


def module_file(name: str) -> Path:
    return ROOT / "src" / Path(*name.split(".")).with_suffix(".py")


def test_baseline_lists_existing_modules_once_in_order():
    mods = baseline()
    assert mods, "the baseline is read from pyproject.toml"
    assert mods == sorted(set(mods))
    for m in mods:
        assert module_file(m).is_file(), f"{m} is gone: remove it from the baseline"


def test_wrong_return_annotations_are_fixed():
    # Extractors that return (count, note) say so: they were annotated -> int.
    src = ROOT / "src" / "delvecat_ingest" / "connectors"
    for path, fn in [
        (src / "splunk" / "usage.py", "extract_adhoc_searches"),
        (src / "splunk" / "usage.py", "extract_rest_api_calls"),
        (src / "splunk" / "data.py", "extract_fields"),
        (src / "soar.py", "extract_playbooks"),
    ]:
        sig = rf"def {fn}\(ctx: Ctx, out: ExtractResult\) -> int \| tuple\[int, str\]:"
        assert re.search(sig, path.read_text("utf-8")), fn


def test_listed_modules_still_have_errors_and_the_rest_check_clean(tmp_path):
    api = pytest.importorskip("mypy.api")
    # The same settings without the baseline: which modules have errors now.
    cfg = tmp_path / "mypy.ini"
    cfg.write_text(
        "[mypy]\npython_version = 3.10\n"
        "[mypy-yaml.*,yaml,defusedxml.*,defusedxml,jsonschema.*,jsonschema]\n"
        "ignore_missing_imports = True\n",
        "utf-8",
    )
    out, err, status = api.run(
        [
            "--config-file",
            str(cfg),
            "--cache-dir",
            str(tmp_path / "cache"),
            "--no-error-summary",
            str(ROOT / "src"),
        ]
    )
    assert status in (0, 1), err
    failing = set()
    for line in out.splitlines():
        m = re.match(r"(?:.*[/\\])?src[/\\](.+?)\.py:\d+: error:", line)
        if m:
            failing.add(m.group(1).replace("/", ".").replace("\\", "."))
    listed = set(baseline())
    assert sorted(listed - failing) == [], "these now check clean: remove them from the baseline"
    assert sorted(failing - listed) == [], "type errors outside the baseline (uv run mypy)"
