"""One answer to "is Hecate getting better at turning a report into hunts?".

    python evals/compare/scoreboard.py sheet RUNS/VERSION REPORTS OUT.md      hunts that still need your mark
    python evals/compare/scoreboard.py marks OUT.md                           save the marks you wrote
    python evals/compare/scoreboard.py add RUNS/VERSION REPORTS --note TEXT   score a run and rewrite SCOREBOARD.md
    python evals/compare/scoreboard.py show

The main number is good hunts per report. A good hunt passes every automatic check and a
person said they would run it as is or after minor edits. A run is compared with the best
earlier run on the same reports, so a slow decline shows. A change that chance could
explain is reported as no clear change. Run lab.py first: Elasticsearch, not the parser,
decides whether a query works. No model is called and no report text is saved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import checks  # noqa: E402
import review  # noqa: E402

HISTORY = HERE.parent / "scoreboard" / "runs.jsonl"
MARKS = HERE.parent / "scoreboard" / "marks.json"
PAGE = HERE.parent / "SCOREBOARD.md"
PER_REPORT = 5
CHANCE = 1.64  # nine times in ten, chance alone moves a number less than this many standard errors


def _digest(text: str) -> str:
    """A number, so that the secret scan does not take a page of digests for keys."""
    return str(int(hashlib.sha256(text.encode()).hexdigest()[:15], 16))


def hunt_key(case: str, query: str) -> str:
    """A mark belongs to a report and a query, however the query is laid out."""
    return _digest(f"{case}\n{review.lay_out(query)}")


def _hunts(run: Path, reports: dict[str, str]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for result in sorted(run.glob("*/result.json")):
        case = result.parent.name
        lab_file = result.parent / "lab.json"
        lab = json.loads(lab_file.read_text()) if lab_file.exists() else {}
        for hunt in review.hunts(result.parent):
            key = hunt_key(case, hunt["query"])
            checked = {"key": key, "case": case, "query": hunt["query"], "lab": False, **checks.check(hunt, reports[case])}
            if hunt["query"] in lab:  # Elasticsearch decides, not the parser
                checked |= {"lab": True, "parses": not lab[hunt["query"]]}
            found.setdefault(key, checked)
    return list(found.values())


def _to_mark(hunts: list[dict[str, Any]], marks: dict[str, str]) -> list[dict[str, Any]]:
    """Every hunt if all are marked, else five per report, picked by digest so nobody chooses them."""
    if all(hunt["key"] in marks for hunt in hunts):
        return hunts
    chosen = []
    for case in sorted({hunt["case"] for hunt in hunts}):
        mine = sorted((hunt for hunt in hunts if hunt["case"] == case), key=lambda hunt: _digest("pick" + hunt["key"]))
        chosen += mine[:PER_REPORT]
    return chosen


def sample(run: Path, reports: dict[str, str], marks: dict[str, str]) -> list[dict[str, Any]]:
    return [hunt for hunt in _to_mark(_hunts(run, reports), marks) if hunt["key"] not in marks]


def _prompt_hash(result: dict[str, Any]) -> str:
    """The first 8 characters, from the generation record. The secret scan takes 12 or more for a key if they vary enough."""
    value = result.get("prompt_sha256")
    whole = isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{8}(?:[0-9a-fA-F]{4}|[0-9a-fA-F]{56})?", value)
    return value[:8].lower() if whole else "unknown"


def measure(run: Path, reports: dict[str, str], marks: dict[str, str]) -> dict[str, Any]:
    results = {path.parent.name: json.loads(path.read_text()) for path in sorted(run.glob("*/result.json"))}
    if not results:
        raise ValueError(f"{run} has no results")
    prompts = sorted({_prompt_hash(result) for result in results.values()})
    hunts = _hunts(run, reports)
    chosen = _to_mark(hunts, marks)
    marked = [hunt for hunt in chosen if hunt["key"] in marks]
    usable = [hunt for hunt in marked if marks[hunt["key"]] in review.MARKS[:2] and hunt["parses"] is not False]
    good = [hunt for hunt in usable if not hunt["unknown_fields"] and hunt["quote_in_report"]]
    return {
        "version": run.name,
        "prompt_sha256": prompts[0] if len(prompts) == 1 and prompts[0] != "unknown" else None,
        **({"prompt_hashes": prompts} if len(prompts) > 1 else {}),
        "reports": len(results),
        "reports_digest": _digest("\n".join(sorted(_digest(reports[case]) for case in results))),
        "report_digests": sorted(_digest(reports[case]) for case in results),
        "failed_runs": sum(result["outcome"] not in ("ok", "draft_created") for result in results.values()),
        "hunts": len(hunts),
        "parse_failed": sum(hunt["parses"] is False for hunt in hunts),
        "lab_checked": sum(hunt["lab"] for hunt in hunts),
        "parse_not_checked": sum(hunt["parses"] is None for hunt in hunts),
        "unknown_fields": sum(bool(hunt["unknown_fields"]) for hunt in hunts),
        "quote_found": sum(hunt["quote_in_report"] for hunt in hunts),
        "marked": len(marked),
        "marks_needed": len(chosen) - len(marked),
        "usable": len(usable),
        "good": len(good),
        "gaps": sum(len(result["not_covered"]) for result in results.values()),
        "cost_usd": round(sum((result.get("data") or {}).get("cost_usd") or 0 for result in results.values()), 4),
        "seconds": round(sum(result["seconds"] for result in results.values()), 1),
    }


def check_unseen(reports: dict[str, str], history: list[dict[str, Any]]) -> None:
    used = {digest for row in history if row["set"] == "development" for digest in row["report_digests"]}
    seen = sorted(case for case, text in reports.items() if _digest(text) in used)
    if seen:
        raise ValueError(f"already used for development, so not unseen: {', '.join(seen)}")


def per_report(row: dict[str, Any]) -> float:
    """Good hunts per report. With a sample marked, the sample's rate stands for the rest."""
    return row["good"] / row["marked"] * row["hunts"] / row["reports"] if row["marked"] else 0.0


def verdict(row: dict[str, Any], history: list[dict[str, Any]]) -> tuple[str, str]:
    """Compare a run with the best earlier one on the same reports."""
    if row["marks_needed"]:
        return "WAITING FOR MARKS", f"{row['marks_needed']} hunts need your mark"
    same = [
        old
        for old in history
        if (old["set"], old["reports_digest"]) == (row["set"], row["reports_digest"]) and not old["marks_needed"]
    ]
    if not same:
        return "FIRST RUN", "nothing earlier on these reports to compare with"
    best = max(same, key=per_report)
    broken = {
        "failed_runs": "reports that failed",
        "parse_failed": "queries that do not parse",
        "unknown_fields": "hunts with unknown fields",
    }
    worse = [f"{label}: {best[name]} to {row[name]}" for name, label in broken.items() if row[name] > best[name]]
    if worse:
        return "BACKWARD", "; ".join(worse)

    def rate(one: dict[str, Any]) -> tuple[float, float]:
        n = one["marked"]
        smoothed = (one["good"] + 1) / (n + 2)  # keeps 0% and 100% from looking certain
        return (one["good"] / n if n else 0.0), smoothed * (1 - smoothed) / (n + 2)

    (new_rate, new_var), (old_rate, old_var) = rate(row), rate(best)
    rate_change = (new_rate - old_rate) / math.sqrt(new_var + old_var)
    new_count, old_count = per_report(row) * row["reports"], per_report(best) * best["reports"]
    count_change = (new_count - old_count) / math.sqrt(max(new_count + old_count, 1))
    detail = f"good hunts per report {per_report(best):.1f} to {per_report(row):.1f}, share that are good {old_rate:.0%} to {new_rate:.0%}"
    if min(rate_change, count_change) < -CHANCE:
        return "BACKWARD", detail
    if max(rate_change, count_change) > CHANCE:
        return "FORWARD", detail
    return "NO CLEAR CHANGE", detail + "; chance could explain this"


def bars(row: dict[str, Any] | None) -> list[tuple[str, str, str, str]]:
    """The finish line from the plan: (measure, bar, result, met / missed / not measured)."""
    nothing = ("", "not measured")

    def share(count: int, total: int, least: float) -> tuple[str, str]:
        return (
            (f"{count} of {total} ({count / total:.0%})", "met" if count / total >= least else "missed") if total else nothing
        )

    fields = usable = quote = ran = nothing
    if row:
        if row.get("lab_checked") == row["hunts"]:
            ran = share(row["hunts"] - row["parse_failed"], row["hunts"], 1.0)
        fields = (str(row["unknown_fields"]), "missed" if row["unknown_fields"] else "met")
        if not row["marks_needed"]:
            usable = share(row["usable"], row["marked"], 0.8)
        quote = (share(row["quote_found"], row["hunts"], 0.95)[0] + " found; support not marked", "not measured")
    return [
        ("Parse and run in the lab", "100%", *ran),
        ("Hunts using unknown fields", "0", *fields),
        ("Quote is in the report and supports the hunt", "at least 95%", *quote),
        ("Would run as is or after minor edits", "at least 80%", *usable),
        ("Labelled behaviors covered", "at least 60%", *nothing),
        ("Labelled behaviors neither covered nor listed", "0", *nothing),
        ("Reports with nothing to hunt that get no hunts", "3 of 3", *nothing),
    ]


def page(history: list[dict[str, Any]]) -> str:
    unseen = [row for row in history if row["set"] == "unseen"]
    finish = bars(unseen[-1] if unseen else None)
    met = sum(state == "met" for *_, state in finish)
    lines = [
        "# Scoreboard",
        "",
        "Written by `evals/compare/scoreboard.py`; do not edit by hand.",
        "",
        f"**Finish line: {met} of 7 bars met on reports Hecate has never seen.**" + ("" if unseen else " No unseen run yet."),
        "",
    ]
    if history:
        state, why = verdict(history[-1], history[:-1])
        lines += [f"**Latest run: {state}.** {why[0].upper()}{why[1:]}.", ""]
    lines += ["## Finish line", "", "| Measure | Bar | Result | State |", "|---|---|---|---|"]
    lines += [f"| {' | '.join(line)} |" for line in finish]
    lines += [
        "",
        "## Every run",
        "",
        "A good hunt passes every automatic check, and a person would run it as is or after minor edits.",
        "Each run is compared with the best earlier run on the same reports.",
        "",
        "| Date | Version | Prompt | Reports | Good hunts per report | Share that are good | Hunts | Gaps | Cost | Verdict | Note |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for index, row in enumerate(history):
        prompt = _prompt_hash(row)
        if row.get("prompt_hashes"):
            prompt = "mixed (" + ", ".join(row["prompt_hashes"]) + ")"
        waiting = bool(row["marks_needed"])
        good = "-" if waiting else f"{per_report(row):.1f}"
        share = "-" if waiting or not row["marked"] else f"{row['good'] / row['marked']:.0%}"
        lines.append(
            f"| {row['date']} | {row['version']} | {prompt} | {row['reports']} {row['set']} | {good} | {share} "
            f"| {row['hunts']} | {row['gaps']} | ${row['cost_usd']:.2f} | {verdict(row, history[:index])[0]} | {row['note']} |"
        )
    return "\n".join(lines) + "\n"


def _load() -> list[dict[str, Any]]:
    return [json.loads(line) for line in HISTORY.read_text().splitlines()] if HISTORY.exists() else []


def _marks() -> dict[str, str]:
    return json.loads(MARKS.read_text()) if MARKS.exists() else {}


def _commit() -> str:
    done = subprocess.run(["git", "rev-parse", "--short=7", "HEAD"], cwd=HERE, capture_output=True, text=True, check=False)
    return done.stdout.strip()


def _save_marks(sheet: str) -> int:
    """Read a marked sheet. Each hunt's key is worked out from its report and query, not from its number."""
    marks = _marks()
    parts = re.findall(r"^## H-\d+\n\nReport: (.+?)\n\n```\n(.*?)\n```\n\nMark:[ \t]*([^\n]*)$", sheet, re.M | re.S)
    if len(parts) != sheet.count("\nMark:"):
        raise ValueError("a hunt in the sheet has lost its layout; nothing was saved")
    for case, query, mark in parts:
        mark = mark.strip().lower().rstrip(".")
        if mark not in review.MARKS:
            raise ValueError(f"a hunt for {case} is marked {mark!r}; write one of {', '.join(review.MARKS)}")
        marks[hunt_key(case, query)] = mark
    MARKS.parent.mkdir(exist_ok=True)
    MARKS.write_text(json.dumps(marks, indent=0, sort_keys=True) + "\n")
    return len(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("action", choices=("sheet", "marks", "add", "show"))
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--note", default="")
    parser.add_argument("--gaps", type=int, help="gaps counted by hand, for a version that lists them only in its draft")
    parser.add_argument("--unseen-by", default="", help="your name, if Hecate has never been run or tuned on these reports")
    args = parser.parse_args()
    history = _load()
    if args.action == "marks":
        print(f"{_save_marks(args.paths[0].read_text())} marks saved")
        return 0
    if args.action in ("sheet", "add"):
        run = args.paths[0]
        texts = {path.stem: path.read_text() for path in args.paths[1].glob("*.txt")}
        if args.action == "sheet":
            out = args.paths[2]
            if out.exists():
                raise SystemExit(f"{out} exists; it may hold marks, so it is not replaced")
            hunts = sample(run, texts, _marks())
            body = "".join(
                f"\n## H-{n:02d}\n\nReport: {hunt['case']}\n\n```\n{review.lay_out(hunt['query'])}\n```\n\nMark: \n"
                for n, hunt in enumerate(hunts, 1)
            )
            out.write_text(review.HEAD + body)
            print(f"{len(hunts)} hunts to mark in {out}")
            return 0
        row = measure(run, texts, _marks())
        used = {path.parent.name: texts[path.parent.name] for path in run.glob("*/result.json")}
        if args.unseen_by:
            check_unseen(used, history)
        same_run = _digest("".join(sorted(_digest(path.read_text()) for path in run.glob("*/result.json"))))
        row |= {
            "set": "unseen" if args.unseen_by else "development",
            "unseen_by": args.unseen_by,
            "run": same_run,
            "note": args.note.replace("|", "/").replace("\n", " "),
            "date": f"{datetime.now(UTC):%Y-%m-%d}",
            "core": _commit(),
        }
        if args.gaps is not None:
            row["gaps"] = args.gaps
        old = next((n for n, entry in enumerate(history) if entry["run"] == same_run), None)
        if old is None:
            history.append(row)
        else:  # the same run again, usually with more marks: keep its place, date and code version
            history[old] = (
                row | {name: history[old][name] for name in ("date", "core")} | {"note": row["note"] or history[old]["note"]}
            )
        HISTORY.parent.mkdir(exist_ok=True)
        HISTORY.write_text("".join(json.dumps(entry, sort_keys=True) + "\n" for entry in history))
        PAGE.write_text(page(history))
        place = len(history) - 1 if old is None else old
        print(": ".join(verdict(history[place], history[:place])))
        return 0
    print(page(history))
    return 0


if __name__ == "__main__":
    sys.exit(main())
