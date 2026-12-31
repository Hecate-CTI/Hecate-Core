"""The scoreboard says forward, backward or no clear change, and never fills in what was not measured."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evals" / "compare"))

import scoreboard  # noqa: E402

REPORT = "The loader ran schtasks /create every 15 minutes."


def row(good, marked, hunts=None, **changes):
    base = {
        "set": "development", "reports_digest": "r1", "reports": 3, "hunts": hunts or marked, "marked": marked, "good": good,
        "usable": good, "marks_needed": 0, "failed_runs": 0, "parse_failed": 0, "unknown_fields": 0,
    }  # fmt: skip
    return base | changes


def test_a_large_drop_is_backward_and_a_large_rise_is_forward():
    assert scoreboard.verdict(row(10, 40), [row(35, 40)])[0] == "BACKWARD"
    assert scoreboard.verdict(row(35, 40), [row(10, 40)])[0] == "FORWARD"


def test_a_difference_that_chance_explains_is_not_called_progress():
    assert scoreboard.verdict(row(31, 40), [row(29, 40)])[0] == "NO CLEAR CHANGE"


def test_fewer_hunts_at_the_same_rate_is_not_progress():
    assert scoreboard.verdict(row(8, 9), [row(34, 40)])[0] == "BACKWARD"


def test_many_more_hunts_at_a_worse_rate_is_not_progress():
    assert scoreboard.verdict(row(50, 150), [row(35, 40)])[0] == "BACKWARD"


def test_a_hunt_with_a_broken_query_is_backward_whatever_the_marks_say():
    assert scoreboard.verdict(row(40, 41, parse_failed=1), [row(10, 40)])[0] == "BACKWARD"
    assert scoreboard.verdict(row(40, 41, unknown_fields=1), [row(10, 40)])[0] == "BACKWARD"


def test_a_report_that_failed_to_run_is_backward():
    assert scoreboard.verdict(row(40, 41, failed_runs=1), [row(10, 40)])[0] == "BACKWARD"


def test_slow_decline_is_measured_against_the_best_run_not_the_last():
    history = [row(38, 40), row(33, 40), row(28, 40)]
    assert scoreboard.verdict(row(25, 40), history)[0] == "BACKWARD"


def test_other_reports_and_unfinished_marks_are_not_compared():
    assert scoreboard.verdict(row(10, 40), [row(35, 40, reports_digest="other")])[0] == "FIRST RUN"
    assert scoreboard.verdict(row(10, 40, marks_needed=5), [row(35, 40)])[0] == "WAITING FOR MARKS"
    assert scoreboard.verdict(row(10, 40), [row(35, 40, marks_needed=1)])[0] == "FIRST RUN"


def test_bars_that_were_not_measured_are_not_met():
    results = scoreboard.bars(row(40, 40, set="unseen", quote_found=40))
    states = {name: state for name, _, _, state in results}
    assert len(results) == 7
    assert states["Would run as is or after minor edits"] == "met"
    assert states["Parse and run in the lab"] == "not measured"
    assert states["Labelled behaviors covered"] == "not measured"
    assert scoreboard.bars(None)[0][3] == "not measured"


@pytest.fixture
def saved(tmp_path):
    folder = tmp_path / "runs" / "short" / "case-a"
    folder.mkdir(parents=True)
    hunts = [
        {"title": f"t{n}", "query": f'process where process.name : "loader{n}"', "quote": "ran schtasks /create"}
        for n in range(8)
    ]
    hunts.append({"title": "bad", "query": 'any where acme.thing == "x"', "quote": "not there"})
    result = {"outcome": "ok", "hunts": hunts, "not_covered": [{}], "seconds": 2, "data": {"cost_usd": 0.1}}
    (folder / "result.json").write_text(json.dumps(result))
    return tmp_path / "runs"


def test_a_run_is_scored_from_its_files(saved):
    keys = [
        scoreboard.hunt_key("case-a", h["query"]) for h in json.loads(next(saved.glob("*/*/result.json")).read_text())["hunts"]
    ]
    done = scoreboard.measure(saved / "short", {"case-a": REPORT}, dict.fromkeys(keys, "run as is"))
    assert (done["hunts"], done["marked"], done["marks_needed"]) == (9, 9, 0)
    assert done["usable"] == 9
    assert done["good"] == 8, "a usable mark does not excuse an unknown field or a missing quote"
    assert (done["unknown_fields"], done["quote_found"], done["gaps"], done["cost_usd"]) == (1, 8, 1, 0.1)


def test_five_random_hunts_per_report_are_enough_and_cannot_be_picked(saved):
    none = scoreboard.measure(saved / "short", {"case-a": REPORT}, {})
    assert none["marks_needed"] == 5
    sample = scoreboard.sample(saved / "short", {"case-a": REPORT}, {})
    assert len(sample) == 5
    others = {
        scoreboard.hunt_key("case-a", h["query"]) for h in json.loads(next(saved.glob("*/*/result.json")).read_text())["hunts"]
    }
    others -= {item["key"] for item in sample}
    assert scoreboard.measure(saved / "short", {"case-a": REPORT}, dict.fromkeys(others, "run as is"))["marks_needed"] == 5


def test_development_reports_cannot_be_recorded_as_unseen(saved):
    reports = {"case-a": REPORT}
    first = scoreboard.measure(saved / "short", reports, {}) | {"set": "development"}
    with pytest.raises(ValueError, match="already used"):
        scoreboard.check_unseen(reports, [first])
    scoreboard.check_unseen({"case-b": "another report"}, [first])


def test_the_page_shows_the_main_number_and_no_report_text():
    page = scoreboard.page([row(35, 40, date="2026-12-30", version="short", cost_usd=0.3, gaps=4, quote_found=40, note="n")])
    assert "0 of 7" in page
    assert "No unseen run yet" in page
    assert "11.7" in page


def test_the_lab_overrules_the_parser_and_a_refused_query_is_not_good(saved):
    """The parser passes queries that Elasticsearch refuses, and refuses some that it runs."""
    run, reports = saved / "short", {"case-a": REPORT}
    queries = [hunt["query"] for hunt in json.loads((run / "case-a/result.json").read_text())["hunts"]]
    marks = {scoreboard.hunt_key("case-a", query): "run as is" for query in queries}
    before = scoreboard.measure(run, reports, marks)
    assert before["lab_checked"] == 0
    results = {query: "" for query in queries} | {queries[0]: "1st argument must be [ip]"}
    (run / "case-a/lab.json").write_text(json.dumps(results))
    after = scoreboard.measure(run, reports, marks)
    assert (after["lab_checked"], after["parse_failed"]) == (len(queries), 1)
    assert after["good"] == before["good"] - 1
    assert after["usable"] == before["usable"] - 1  # nobody can run it, whatever its mark
    states = {name: (result, state) for name, _, result, state in scoreboard.bars(after)}
    assert states["Parse and run in the lab"] == ("8 of 9 (89%)", "missed")


def test_a_run_only_partly_checked_in_the_lab_does_not_meet_that_bar():
    states = {name: state for name, _, _, state in scoreboard.bars(row(8, 8, quote_found=8, lab_checked=7))}
    assert states["Parse and run in the lab"] == "not measured"
    states = {name: state for name, _, _, state in scoreboard.bars(row(8, 8, quote_found=8, lab_checked=8))}
    assert states["Parse and run in the lab"] == "met"


def test_add_records_the_generation_prompt_and_shows_a_short_hash(saved, tmp_path, monkeypatch):
    run = saved / "short"
    result = run / "case-a/result.json"
    digest = "1a2b3c4d" * 8
    result.write_text(json.dumps(json.loads(result.read_text()) | {"prompt_sha256": digest}))
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "case-a.txt").write_text(REPORT)
    monkeypatch.setattr(scoreboard, "HISTORY", tmp_path / "runs.jsonl")
    monkeypatch.setattr(scoreboard, "PAGE", tmp_path / "page.md")
    monkeypatch.setattr(scoreboard, "MARKS", tmp_path / "marks.json")
    monkeypatch.setattr(sys, "argv", ["scoreboard.py", "add", str(run), str(reports)])
    for revision in ("aaaaaaa", "bbbbbbb"):
        monkeypatch.setattr(scoreboard, "_commit", lambda rev=revision: rev)
        assert scoreboard.main() == 0
        (record,) = scoreboard._load()
        assert record["prompt_sha256"] == digest[:12]  # the secret scan takes a whole one for a key
        page = scoreboard.PAGE.read_text()
        assert "| Prompt |" in page and f"| {digest[:12]} |" in page


@pytest.mark.parametrize(
    ("other", "expected"), [("b" * 64, "b" * 12), (None, "unknown"), ("not a hash | injected text", "unknown")]
)
def test_a_run_with_different_or_missing_prompts_is_not_attributed_to_one_prompt(saved, other, expected):
    run = saved / "short"
    first = run / "case-a/result.json"
    second = run / "case-b/result.json"
    second.parent.mkdir()
    raw = json.loads(first.read_text())
    first.write_text(json.dumps(raw | {"prompt_sha256": "a" * 64}))
    second.write_text(json.dumps(raw | {"prompt_sha256": other}))
    score = scoreboard.measure(run, {"case-a": REPORT, "case-b": REPORT}, {})
    assert score["prompt_sha256"] is None
    assert score["prompt_hashes"] == ["a" * 12, expected]
    page = scoreboard.page([score | {"date": "2026-12-30", "set": "development", "note": ""}])
    assert "mixed" in page and "injected text" not in page


def test_old_results_and_history_have_no_inferred_prompt(saved):
    score = scoreboard.measure(saved / "short", {"case-a": REPORT}, {})
    assert score["prompt_sha256"] is None
    del score["prompt_sha256"]
    page = scoreboard.page([score | {"date": "2026-12-30", "set": "development", "note": ""}])
    assert "| unknown |" in page
