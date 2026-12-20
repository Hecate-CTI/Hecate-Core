"""Persisted probe evidence drives the review surfaces, including legacy false misses."""

import json

import pytest
import yaml
from rich.console import Console

from hecate_agent.commands._hunt_lifecycle import _build_brief, _build_export_dict
from hecate_agent.commands.monitor_metrics import HuntsMetrics
from hecate_agent.commands.monitor_views import _hunts_table
from hecate_agent.core.lab_probe import probe_from_frontmatter


@pytest.mark.parametrize(
    "rows,status,execution,coverage,finding,total",
    [
        ([("miss", 0)] * 2, "miss", "complete", "unknown", "no_matches", 0),
        ([("error", 0)] * 7 + [("miss", 0)], "incomplete", "incomplete", "unknown", "no_matches_in_completed_queries", 0),
        ([("hit", 4), ("error", 0)], "incomplete", "incomplete", "observed_matches", "matches", 4),
        ([("overmatch", 501), ("error", 0)], "incomplete", "incomplete", "observed_matches", "matches", 501),
        ([("error", 5)], "error", "failed", "observed_matches", "matches", 5),
        ([("error", 0)], "error", "failed", "unknown", "unknown", 0),
    ],
)
def test_saved_evidence_agrees_across_views(tmp_path, rows, status, execution, coverage, finding, total):
    fm = {
        "hunt_id": "H-0073",
        "lab_probe": "miss",
        "lab_probe_provider": "elastic",
        "lab_probe_window_days": 1,
        "lab_probe_results": [
            {"query_file": f"q{i}.eql", "outcome": outcome, "hits": hits} for i, (outcome, hits) in enumerate(rows)
        ],
    }
    hunt = {"frontmatter": fm}
    report = _build_export_dict(hunt, tmp_path, False, True)["lab_probe"]
    assert [report[k] for k in ("status", "execution", "coverage", "finding", "total_hits")] == [
        status,
        execution,
        coverage,
        finding,
        total,
    ]
    assert report["results"] == fm["lab_probe_results"]
    assert report == probe_from_frontmatter({**fm, "lab_probe_results": json.dumps(fm["lab_probe_results"])})
    assert f"**Lab probe:** {status} " in _build_brief(hunt)
    (tmp_path / "hunts").mkdir()
    (tmp_path / "hunts/H-0073.md").write_text("---\n" + yaml.safe_dump(fm) + "---\n")
    console = Console(record=True, width=120)
    console.print(_hunts_table(tmp_path, HuntsMetrics(total_hunts=1)))
    assert status in console.export_text()


def test_missing_fields_preserves_partial_hits_and_distinguishes_missing_index():
    rows = [{"outcome": "hit", "hits": 2}, {"outcome": "error", "coverage": "missing_fields"}]
    fm = {"lab_probe": "hit", "lab_probe_provider": "elastic", "lab_probe_results": rows}
    report = probe_from_frontmatter(fm)
    assert (report["status"], report["coverage"], report["total_hits"]) == ("incomplete", "missing_fields", 2)
    rows.append({"outcome": "error", "coverage": "missing_source"})
    assert probe_from_frontmatter(fm)["coverage"] == "missing_source"
