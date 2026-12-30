"""Make one shuffled review file from all versions' hunts, and count the marks afterwards.

    python evals/compare/review.py build RUNS REPORTS OUT     writes OUT/review.md and OUT/answer-key.json
    python evals/compare/review.py score OUT/review.md OUT/answer-key.json

The review file shows the report and the query only. Titles and quotes are left out because
their wording gives the version away; the key keeps them, with the result of every check.
A query that several versions wrote is shown once and its mark counts for each of them.
"""

from __future__ import annotations

import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import checks  # noqa: E402

MARKS = ("run as is", "run after minor edits", "would not run")
HEAD = """# Hunts to review

After "Mark:", write one of: run as is / run after minor edits / would not run

The queries are Elastic EQL, in random order. Add any comment on the line below a mark.
"""


def lay_out(query: str) -> str:
    """One layout for every query: single spaces, with a new line for each outer condition or step."""
    parts = re.split(r'("""(?:.|\n)*?"""|"(?:\\.|[^"\\])*")', query.strip())
    text, depth = "", 0
    for i, part in enumerate(parts):
        if i % 2:
            text += part
            continue
        for word in re.findall(r"\s+|[()\[\]|]|[^\s()\[\]|]+", part):
            if word.isspace():
                text += "" if text.endswith((" ", "\n", "(", "[")) else " "
                continue
            if (depth == 0 and word in ("and", "or", "[", "|")) or (word == "until" and depth == 0):
                text = text.rstrip() + "\n  "
            depth += word in "([" and len(word) == 1
            depth -= word in ")]" and len(word) == 1
            text = text.rstrip(" ") + word if word in (")", "]") else text + word
    return text.strip()


def hunts(folder: Path) -> list[dict[str, Any]]:
    """What a run produced. Hecate's Elastic queries are files beside their rules."""
    found = list(json.loads((folder / "result.json").read_text())["hunts"])
    for path in sorted((folder / "queries").glob("*/*.eql")):
        rule = yaml.safe_load(path.with_suffix(".yml").read_text())
        quotes = [str(entry["evidence"]) for entry in rule.get("hecate_provenance") or [] if entry.get("evidence")]
        found.append({"title": rule["title"], "query": path.read_text(), "quote": quotes[0] if quotes else ""})
    return found


def build(runs: Path, reports: dict[str, str], seed: int) -> tuple[str, dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for result in sorted(runs.glob("*/*/result.json")):
        case, version = result.parent.name, result.parent.parent.name
        for hunt in hunts(result.parent):
            entry = {"version": version, "title": hunt.get("title", ""), "quote": hunt.get("quote", "")}
            entry.update(checks.check(hunt, reports[case]))
            groups.setdefault((case, lay_out(hunt["query"])), []).append(entry)
    order = list(groups)
    random.Random(seed).shuffle(order)
    sheet, items = [HEAD], {}
    for number, (case, query) in enumerate(order, 1):
        name = f"H-{number:02d}"
        items[name] = {"case": case, "query": query, "from": groups[case, query]}
        sheet.append(f"\n## {name}\n\nReport: {case}\n\n```\n{query}\n```\n\nMark: \n")
    return "".join(sheet), {"seed": seed, "items": items}


def score(sheet: str, key: dict[str, Any]) -> dict[str, dict[str, int]]:
    """Marks per version. Hunts a version wrote twice count once."""
    marks = dict(re.findall(r"^## (H-\d+)$.*?^Mark:[ \t]*([^\n]*)$", sheet, re.M | re.S))
    counts: dict[str, Counter[str]] = {}
    for name, item in key["items"].items():
        mark = marks.get(name, "").strip().lower().rstrip(".")
        if mark not in MARKS:
            raise ValueError(f"{name}: the mark is {mark!r}; write one of {', '.join(MARKS)}")
        for version in {entry["version"] for entry in item["from"]}:
            counts.setdefault(version, Counter())[mark] += 1
    return {version: dict(count) for version, count in sorted(counts.items())}


def main() -> int:
    if sys.argv[1] == "score":
        print(json.dumps(score(Path(sys.argv[2]).read_text(), json.loads(Path(sys.argv[3]).read_text())), indent=1))
        return 0
    runs, texts, out = (Path(arg) for arg in sys.argv[2:5])
    if (out / "review.md").exists():
        raise SystemExit(f"{out / 'review.md'} exists; it may hold marks, so it is not replaced")
    sheet, key = build(runs, {p.stem: p.read_text() for p in texts.glob("*.txt")}, random.SystemRandom().randrange(10**9))
    (out / "review.md").write_text(sheet)
    (out / "answer-key.json").write_text(json.dumps(key, indent=1))
    print(f"{len(key['items'])} hunts to mark")
    return 0


if __name__ == "__main__":
    sys.exit(main())
