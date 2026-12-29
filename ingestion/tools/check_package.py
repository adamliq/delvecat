"""Fail when a Splunk app package holds demo or test data (or a Python cache folder).

The packages are made from the app's own files and the Python it runs: never the demo
catalog, the test fixtures, the tools that read them, or anything they made. Run on each
package ``make splunk-app`` writes (``python3 -I tools/check_package.py <package>...``).
"""

from __future__ import annotations

import re
import sys
import tarfile

# Files and folders that are demo or test data, or tools that need the fixtures.
NAMES = re.compile(
    r"(^|/)(catalog\.json|edges\.json|ingest-pipelines\.json|azure-diagnostics\.json|ip-allowlists\.csv|ip-allowlist-descriptions\.csv|\.demo-parts|\.large|fixtures|tests?"
    r"|synth\.py|parts_manifest\.py|demo_variants\.py|[^/]*\.pyc|__pycache__)(/|$)"
)
# Words that only the demo and test data have (their stacks, people, pipelines, passwords).
WORDS = re.compile(
    r"Acme (?:search head|staging search head|deployment server)|acme-stg|acme-ds"
    r"|acme:uf:|kv-acme-prod|fred\.flinstone|pipe-ingest-001|pipe-edge-001|f5irulesyslogfilter"
    r"|(?:DevPass|Viewer|Publish|Plain|UfPass)-1234!"
)
TEXT = (".js", ".json", ".py", ".conf", ".xml", ".html", ".css", ".txt", ".md", ".meta", ".svg")


def problems(path: str) -> list[str]:
    out = []
    with tarfile.open(path) as tar:
        for m in tar.getmembers():
            if "__pycache__" in m.name.split("/"):
                # Compiled files of whoever made the package: Splunk makes its own.
                out.append(f"{m.name}: a Python cache folder")
            elif NAMES.search(m.name):
                out.append(f"{m.name}: demo or test data")
            elif m.isfile() and m.name.endswith(TEXT):
                f = tar.extractfile(m)
                hit = WORDS.search(f.read().decode("utf-8", "replace")) if f else None
                if hit:
                    out.append(f"{m.name}: has demo data ({hit.group(0)!r})")
    return out


def main() -> int:
    bad = [f"{p}: {x}" for p in sys.argv[1:] for x in problems(p)]
    for line in bad:
        print(line, file=sys.stderr)
    if not bad:
        print(f"No demo or test data in {', '.join(sys.argv[1:])}.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
