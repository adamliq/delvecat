"""The Splunk app's conf files: the legacy package's copies agree with the main ones, the
search assistant's syntax names every option the commands take, and the shipped alerts and
capability are as the README says."""

from __future__ import annotations

import ast
import configparser
import re
from pathlib import Path

import pytest

APP = Path(__file__).parents[2] / "splunk-app"
MAIN = APP / "delvecat" / "default"
LEGACY = APP / "legacy" / "default"
BIN = APP / "delvecat" / "bin"


def conf(path: Path) -> dict[str, dict[str, str]]:
    """Stanzas and keys of a Splunk conf file (comments left out)."""
    parser = configparser.ConfigParser(interpolation=None, strict=True, delimiters=("=",))
    parser.optionxform = str  # keys keep their case, as Splunk reads them
    parser.read(path, encoding="utf-8")
    return {name: dict(parser[name]) for name in parser.sections()}


@pytest.mark.parametrize("name", ["commands.conf", "restmap.conf"])
def test_the_legacy_conf_files_match_the_main_ones_but_for_python(name):
    """The legacy package replaces these files whole (Makefile), so a stanza or key added
    to the main one only would silently be missing from it."""
    main, legacy = conf(MAIN / name), conf(LEGACY / name)
    assert set(main) == set(legacy)
    for stanza, keys in main.items():
        want = {**keys, **({"python.required": "3.9"} if "python.required" in keys else {})}
        assert legacy[stanza] == want, stanza
    assert {k.get("python.required") for k in main.values()} == {"3.13"}


def _options(script: Path) -> set[str]:
    """The names a search command declares as ``name = Option(...)``."""
    tree = ast.parse(script.read_text(encoding="utf-8"))
    out = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and getattr(node.value.func, "id", None) == "Option"
        ):
            out.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return out


@pytest.mark.parametrize("command", ["delvecatbuild", "delvecatexport", "delvecatimport"])
def test_searchbnf_names_every_option_the_command_takes(command):
    """The search assistant flags an option its syntax leaves out (role= and hostname=
    once were)."""
    syntax = conf(MAIN / "searchbnf.conf")[f"{command}-command"]["syntax"]
    assert syntax.startswith(command + " ")
    named = set(re.findall(r"\b([a-z]+)=", syntax))
    assert named == _options(BIN / f"{command}.py")
    assert conf(MAIN / "commands.conf")[command]["filename"] == f"{command}.py"


def test_both_scheduled_reports_alert_on_failures_in_a_row():
    reports = conf(MAIN / "savedsearches.conf")
    for name, streak in (("build", 2), ("import", 3)):
        report = reports[f"Licoryx Delvecat - scheduled {name}"]
        assert report["counttype"] == "custom"
        assert report["alert_condition"] == (
            f'search failures_in_row>={streak} OR kvstore="disabled" OR kvstore="failed"'
        )
        # Listed in Triggered Alerts, sending nothing by itself, and shipped off.
        assert report["alert.track"] == "1" and report["actions"] == ""
        assert report["disabled"] == "1" and report["dispatchAs"] == "user"


def test_the_publish_capability_is_given_only_to_the_publisher_role_and_admin():
    """authorize.conf: a [role_x] stanza creates that role where it does not exist, so none
    for sc_admin (a Splunk Cloud role) or any other; the capability gives nothing else."""
    authorize = conf(MAIN / "authorize.conf")
    assert set(authorize) == {
        "capability::delvecat_publish",
        "role_delvecat_publisher",
        "role_admin",
    }
    assert authorize["role_delvecat_publisher"] == {"delvecat_publish": "enabled"}
    assert authorize["role_admin"] == {"delvecat_publish": "enabled"}
    assert not (LEGACY / "authorize.conf").exists()  # the legacy package takes the main one
