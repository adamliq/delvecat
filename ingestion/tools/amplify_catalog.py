"""Add many copies of a small catalog with every kind of object (the demo) to a large
synthetic one, so a stress run covers every page and object type, not only the ones the
synthetic catalog makes (it has no SOAR, ES, UBA, Azure, pipelines, DB Connect...).

Each copy is the small catalog's stacks under new names (``acme`` becomes ``acme-c7``),
its objects and relationships with them. Written sharded, like ``synth --shard``.

    cd ingestion && uv run delvecat-ingest synth --scale 3.4 --topology --out /tmp/big --shard
    python3 tools/stress_catalog.py /tmp/big
    .venv/bin/python tools/amplify_catalog.py ../web/public/catalog /tmp/big 200 /tmp/big-all
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from delvecat_ingest.bundle import load_bundle, write_bundle


def main(small_dir: str, big_dir: str, copies: int, out_dir: str) -> None:
    small = load_bundle(Path(small_dir))
    big = load_bundle(Path(big_dir))
    stacks = [i["id"] for i in small["instances"]]

    def renamer(k: int):
        suffix = f"-c{k}"

        def rename(value: str) -> str:
            head, sep, rest = value.partition(":")
            return f"{head}{suffix}{sep}{rest}" if sep and head in stacks else value

        return suffix, rename

    instances = list(big["instances"])
    entities = list(big["entities"])
    edges = list(big["edges"])
    for k in range(1, copies + 1):
        suffix, rename = renamer(k)
        for i in small["instances"]:
            instances.append({**i, "id": i["id"] + suffix, "name": f"{i.get('name', i['id'])} {k}"})
        for e in small["entities"]:
            entities.append({**e, "id": rename(e["id"]), "instance": e["instance"] + suffix})
        for e in small["edges"]:
            edges.append({**e, "from": rename(e["from"]), "to": rename(e["to"])})
    big.update(instances=instances, entities=entities, edges=edges)
    # What only the small catalog has (a glossary, domains, health history...) comes along once.
    for key, value in small.items():
        if key not in big or big[key] in (None, [], {}):
            big[key] = value
    out = Path(out_dir)
    if out.exists():
        shutil.rmtree(out)
    write_bundle(big, out, shard=True)
    # The files read next to the catalog as if imported on the Build page.
    for name in ("ingest-pipelines.json", "azure-diagnostics.json"):
        if (Path(small_dir) / name).exists():
            shutil.copy(Path(small_dir) / name, out / name)
    print(f"{len(instances)} stacks, {len(entities):,} objects, {len(edges):,} relationships")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4])
