"""Ask Elasticsearch whether it runs each query of a run, before the run is scored.

    ../Hecate-Runner/.venv/bin/python evals/compare/lab.py RUNS/VERSION

Writes lab.json beside each result.json: every query, with the reason it was refused or an
empty string. It uses Hecate-Runner's throwaway container, which has no network. No model is called.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import review  # noqa: E402


def main() -> int:
    from hecate_runner.report_lab import run_queries

    folders = [path.parent for path in sorted(Path(sys.argv[1]).glob("*/result.json"))]
    queries = {folder: sorted({hunt["query"] for hunt in review.hunts(folder)}) for folder in folders}
    results = run_queries({query: query for found in queries.values() for query in found})
    for folder, found in queries.items():
        (folder / "lab.json").write_text(json.dumps({query: results[query] for query in found}, indent=1, ensure_ascii=False))
        print(f"{folder.name}: {sum(not results[query] for query in found)} of {len(found)} run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
