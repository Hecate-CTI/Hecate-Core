"""Interpret draft-time SIEM evidence for writers and readers, including older hunts."""

import json
from typing import Any


def _count(value: Any) -> int:
    try:
        return max(0, int(value))
    except (ValueError, TypeError, OverflowError):
        return 0


def summarize_probe(probe: dict) -> dict:
    """Recompute from persisted rows when available. A query miss says nothing about source coverage."""
    report = dict(probe)
    status = str(report.get("status") or "skipped")
    total = _count(report.get("total_hits"))
    rows = report.get("results")
    gaps = set()
    successful = 0
    if isinstance(rows, list) and rows:
        outcomes = [row.get("outcome") if isinstance(row, dict) else None for row in rows]
        successful = sum(o in ("miss", "hit", "overmatch") for o in outcomes)
        skipped = outcomes.count("skipped")
        errors = len(rows) - successful - skipped
        total = sum(_count(row.get("hits")) for row in rows if isinstance(row, dict))
        gaps = {
            row["coverage"]
            for row in rows
            if isinstance(row, dict) and row.get("coverage") in ("missing_source", "missing_fields")
        }
        if skipped == len(rows):
            status = "skipped"
        elif not successful:
            status = "error"
        elif errors or skipped:
            status = "incomplete"
        elif "overmatch" in outcomes:
            status = "overmatch"
        else:
            status = "hit" if total else "miss"
        window = report.get("window_days") or "?"
        report["queries_run"] = len(rows) - skipped
        report["detail"] = (
            f"{successful}/{len(rows)} queries completed, {errors} failed, {skipped} skipped, {total} hit(s) in {window}d"
        )
    execution = {
        "miss": "complete",
        "hit": "complete",
        "overmatch": "complete",
        "error": "failed",
        "incomplete": "incomplete",
        "unconfigured": "not_run",
        "skipped": "not_run",
    }.get(status, "unknown")
    coverage = "observed_matches" if total and report.get("provider") not in ("mock", "", None) else "unknown"
    if "missing_source" in gaps:
        coverage = "missing_source"
    elif "missing_fields" in gaps:
        coverage = "missing_fields"
    finding = "unknown"
    if total:
        finding = "matches"
    elif status == "miss":
        finding = "no_matches"
    elif successful:
        finding = "no_matches_in_completed_queries"
    report.update(
        status=status,
        total_hits=total,
        execution=execution,
        coverage=coverage,
        finding=finding,
    )
    return report


def probe_from_frontmatter(fm: dict) -> dict:
    if not fm.get("lab_probe"):
        return {}

    # Some legacy review-card readers expose inline YAML values as JSON strings.
    def value(key: str, default: Any) -> Any:
        raw = fm.get(key, default)
        if isinstance(raw, str) and raw.lstrip().startswith(('"', "[")):
            try:
                return json.loads(raw)
            except ValueError:
                pass
        return raw

    return summarize_probe(
        {
            "status": fm["lab_probe"],
            "provider": value("lab_probe_provider", ""),
            "window_days": fm.get("lab_probe_window_days", 0),
            "queries_run": fm.get("lab_probe_queries", 0),
            "total_hits": fm.get("lab_probe_hits", 0),
            "detail": value("lab_probe_detail", ""),
            "results": value("lab_probe_results", []),
        }
    )
