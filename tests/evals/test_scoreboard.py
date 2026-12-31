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
        assert record["prompt_sha256"] == digest[:8]  # the secret scan takes a whole one for a key
        page = scoreboard.PAGE.read_text()
        assert "| Prompt |" in page and f"| {digest[:8]} |" in page


@pytest.mark.parametrize(
    ("other", "expected"), [("b" * 64, "b" * 8), (None, "unknown"), ("not a hash | injected text", "unknown")]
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
    assert score["prompt_hashes"] == ["a" * 8, expected]
    page = scoreboard.page([score | {"date": "2026-12-30", "set": "development", "note": ""}])
    assert "mixed" in page and "injected text" not in page


def test_old_results_and_history_have_no_inferred_prompt(saved):
    score = scoreboard.measure(saved / "short", {"case-a": REPORT}, {})
    assert score["prompt_sha256"] is None
    del score["prompt_sha256"]
    page = scoreboard.page([score | {"date": "2026-12-30", "set": "development", "note": ""}])
    assert "| unknown |" in page


def _case(run, name, hunts, *, outcome="ok"):
    folder = run / name
    folder.mkdir(parents=True, exist_ok=True)
    result = {"outcome": outcome, "hunts": hunts, "not_covered": [{"reason": "no log"}], "seconds": 1}
    (folder / "result.json").write_text(json.dumps(result))
    (folder / "lab.json").write_text(json.dumps({hunt["query"]: "" for hunt in hunts}))


def test_score_all_seven_bars_from_private_inputs(tmp_path, monkeypatch):
    run, reports = tmp_path / "run", tmp_path / "reports"
    reports.mkdir()
    labels = {"one": {"behaviors": {"a": "covered", "b": "covered", "c": "gap"}, "cannot_hunt": {}}}
    _case(run, "one", [{"query": 'process where process.name == "loader"', "quotes": ["The loader ran", "every 15 minutes."]}])
    (reports / "one.txt").write_text(REPORT)
    for n in range(3):
        name = f"quiet-{n}"
        _case(run, name, [])
        labels[name] = {"nothing_to_hunt": True}
        (reports / f"{name}.txt").write_text(f"Only background information {n}")
    label_file, sheet = tmp_path / "private.json", tmp_path / "sheet.md"
    label_file.write_text(json.dumps(labels))
    for name in ("HISTORY", "MARKS", "PAGE"):
        monkeypatch.setattr(scoreboard, name, tmp_path / name)

    def cli(*args):
        monkeypatch.setattr(sys, "argv", ["scoreboard.py", *map(str, args)])
        assert scoreboard.main() == 0

    cli("sheet", run, reports, sheet)
    blank = sheet.read_text()
    assert "Report says:" in blank and "The loader ran" in blank and "every 15 minutes." in blank
    assert "Quote supports it:" in blank
    sheet.write_text(
        blank.replace("Mark: \n", "Mark: run as is\n").replace("Quote supports it: \n", "Quote supports it: yes\n")
    )
    cli("marks", sheet)
    cli("add", run, reports, "--labels", label_file, "--unseen-by", "tester")
    assert "7 of 7" in scoreboard.PAGE.read_text()
    (score,) = scoreboard._load()
    assert scoreboard.bars(score)[4][2] == "2 of 3 (67%)"
    for path in (scoreboard.HISTORY, scoreboard.MARKS, scoreboard.PAGE):
        assert "The loader" not in path.read_text() and "quiet-0" not in path.read_text()
    assert not scoreboard.sample(run, {"one": REPORT}, scoreboard._marks())
    cli("add", run, reports)
    assert scoreboard._load() == [score]
    label_file.write_text('{"one": {"behaviors": {"a":"covered","a":"gap"}}}')
    with pytest.raises(ValueError, match="duplicate"):
        cli("add", run, reports, "--labels", label_file)
    assert scoreboard._load() == [score]
    assert "7 of 7" in scoreboard.PAGE.read_text()
    # A historical run may have only the aggregate support count on record.
    old = {k: v for k, v in scoreboard._marks().items() if not k.startswith("support:")}
    scoreboard.MARKS.write_text(json.dumps(old))
    cli("add", run, reports)
    assert scoreboard._load() == [score]


def test_support_requires_both_a_real_quote_and_the_review_for_this_quote(tmp_path, monkeypatch):
    monkeypatch.setattr(scoreboard, "MARKS", tmp_path / "marks.json")
    run = tmp_path / "run"
    query = 'process where process.name == "loader"'
    sheet = f"""## H-0042

A title

Report: one

Report says: The loader ran

```
{query}
```

Lab: Found its test events.
- Also matches a lookalike

Mark: run as is
Quote supports it: no
"""
    assert scoreboard._save_marks(sheet) == 1
    reports = {"one": REPORT}
    _case(run, "one", [{"query": query, "quote": "The loader ran"}])

    def state():
        return scoreboard.bars(scoreboard.measure(run, reports, scoreboard._marks()))[2][3]

    assert state() == "missed"
    _case(run, "one", [{"query": query, "quote": "made up"}])
    assert state() == "not measured"
    assert len(scoreboard.sample(run, reports, scoreboard._marks())) == 1
    scoreboard._save_marks(sheet.replace("The loader ran", "made up").replace("it: no", "it: yes"))
    assert state() == "missed"
    before = scoreboard.MARKS.read_bytes()
    with pytest.raises(ValueError):
        scoreboard._save_marks(sheet + sheet.replace("it: no", "it: maybe"))
    assert scoreboard.MARKS.read_bytes() == before


def test_legacy_marks_remain_usable_without_inventing_quote_support(tmp_path, monkeypatch):
    monkeypatch.setattr(scoreboard, "MARKS", tmp_path / "marks.json")
    query = 'process where process.name == "loader"'
    _case(tmp_path, "one", [{"query": query, "quote": "The loader ran"}])
    scoreboard._save_marks(f"\n## H-01\n\nReport: one\n\n```\n{query}\n```\n\nMark: run as is\n")
    score = scoreboard.measure(tmp_path, {"one": REPORT}, scoreboard._marks())
    assert score["usable"] == 1 and scoreboard.bars(score)[2][3] == "not measured"
    assert len(scoreboard.sample(tmp_path, {"one": REPORT}, scoreboard._marks())) == 1


def test_failed_run_or_returned_hunt_cannot_count_as_abstention(tmp_path):
    reports = {"one": REPORT, "two": "two", "three": "three", "four": "four"}
    _case(tmp_path, "one", [{"query": "any where true", "quote": "The loader ran"}])
    _case(tmp_path, "two", [], outcome="error")
    _case(tmp_path, "three", [])
    _case(tmp_path, "four", [{"query": "any where true", "quote": "four"}])
    labels = {name: {"nothing_to_hunt": True} for name in reports}
    labels["one"] = {"behaviors": {"a": "covered", "b": "gap", "c": "missed"}, "cannot_hunt": {}}
    score = scoreboard.measure(tmp_path, reports, {}, labels=labels)
    assert [bar[3] for bar in scoreboard.bars(score)[4:]] == ["missed"] * 3
    assert "1 of 3" in scoreboard.bars(score)[6][2]


def test_thresholds_and_incomplete_evidence():
    score = row(
        20,
        20,
        quote_found=20,
        support_marked=19,
        supported=19,
        behaviors=5,
        cannot_hunt_complete=True,
        covered=3,
        missed=0,
        nothing_reports=2,
        abstained=2,
    )
    assert [bar[3] for bar in scoreboard.bars(score)[2:]] == ["not measured", "met", "met", "met", "not measured"]
    assert scoreboard.bars(score | {"support_marked": 20})[2][3] == "met"
    assert scoreboard.bars(score | {"support_marked": 20, "supported": 18})[2][3] == "missed"
    assert scoreboard.bars(score | {"support_marked": 20, "quote_found": 18})[2][3] == "missed"


@pytest.mark.parametrize(
    "labels",
    [{}, {"other": {"nothing_to_hunt": True}}, {"case-a": {"behaviors": {}}}, {"case-a": {"behaviors": {"a": "typo"}}}],
)
def test_invalid_labels_are_not_silently_scored(saved, labels):
    with pytest.raises(ValueError):
        scoreboard.measure(saved / "short", {"case-a": REPORT}, {}, labels=labels)


def test_sheet_round_trips_all_evidence_and_separates_model_reasoning(tmp_path, monkeypatch):
    for name in ("HISTORY", "MARKS"):
        monkeypatch.setattr(scoreboard, name, tmp_path / name)
    run, reports, sheet = tmp_path / "run", tmp_path / "reports", tmp_path / "review.md"
    reports.mkdir()
    report = REPORT + " The file was loader.exe. It was on a workstation."
    (reports / "one.txt").write_text(report)
    query = 'process where process.name == "loader.exe"'
    hunt = {
        "query": query,
        "quotes": ["The loader ran", "every 15 minutes."],
        "value_lines": ["The file was loader.exe.", "It was on a workstation."],
        "added": "Assume\nprocess logging.",
        "not_in_report": ["missing.exe", "other.exe"],
    }
    _case(run, "one", [hunt])
    monkeypatch.setattr(sys, "argv", ["scoreboard.py", "sheet", str(run), str(reports), str(sheet)])
    assert scoreboard.main() == 0
    blank = sheet.read_text()
    lines = blank.splitlines()
    assert "Report says: The loader ran every 15 minutes. The file was loader.exe. It was on a workstation." in lines
    assert "Model reasoning (not from the report): Assume process logging." in lines
    assert "Values not in the report: missing.exe, other.exe" in lines
    marked = blank.replace("Mark: \n", "Mark: run as is\n").replace("Quote supports it: \n", "Quote supports it: yes\n")
    assert scoreboard._save_marks(marked) == 1
    marks = scoreboard._marks()
    assert not scoreboard.sample(run, {"one": report}, marks)
    assert scoreboard.measure(run, {"one": report}, marks)["supported"] == 1
    for change in ({"value_lines": hunt["value_lines"][:1]}, {"quotes": ["The loader ran"]}):
        _case(run, "one", [hunt | change])
        (changed,) = scoreboard.sample(run, {"one": report}, marks)
        assert changed["mark"] == "run as is" and changed["support"] == ""
    _case(run, "one", [hunt | {"added": "new assumption", "not_in_report": []}])
    assert not scoreboard.sample(run, {"one": report}, marks)


@pytest.mark.parametrize("extra", [{}, {"value_lines": []}])
def test_no_value_lines_reuses_existing_citation_decisions(tmp_path, extra):
    query = "any where true"
    _case(tmp_path, "one", [{"query": query, "quotes": ["The loader", "ran"]} | extra])
    key = scoreboard.hunt_key("one", query)
    old = "support:" + scoreboard._digest(key + "\nThe loader ran")
    assert not scoreboard.sample(tmp_path, {"one": REPORT}, {key: "run as is", old: "yes"})


def test_non_huntable_behaviors_count_only_towards_omissions(tmp_path):
    _case(tmp_path, "one", [{"query": "any where true", "quote": "The loader"}])
    labels = {"one": {"behaviors": {"a": "covered", "b": "missed"}, "cannot_hunt": {"c": "gap", "d": "missed"}}}
    score = scoreboard.measure(tmp_path, {"one": REPORT}, {}, labels=labels)
    assert (score["covered"], score["behaviors"], score["missed"]) == (1, 2, 2)
    assert scoreboard.bars(score)[4][2:] == ("1 of 2 (50%)", "missed")
    assert scoreboard.bars(score)[5][2:] == ("2", "missed")
    labels["one"]["behaviors"]["b"] = "covered"
    bars = scoreboard.bars(scoreboard.measure(tmp_path, {"one": REPORT}, {}, labels=labels))
    assert bars[4][2:] == ("2 of 2 (100%)", "met")
    assert bars[5][2:] == ("1", "missed")


def test_omissions_need_a_decision_for_every_behavior_report(tmp_path):
    reports = {"one": REPORT, "two": "another", "quiet": "background"}
    for case in reports:
        _case(tmp_path, case, [])
    labels = {"one": {"behaviors": {"a": "gap"}}, "two": {"behaviors": {"b": "gap"}}, "quiet": {"nothing_to_hunt": True}}

    def omission():
        return scoreboard.bars(scoreboard.measure(tmp_path, reports, {}, labels=labels))[5][3]

    assert omission() == "not measured"
    labels["one"]["cannot_hunt"] = {"x": "gap"}
    assert omission() == "not measured"
    labels["two"]["cannot_hunt"] = {}
    assert omission() == "met"
    assert scoreboard.bars(row(1, 1, quote_found=1, behaviors=1, covered=1, missed=0))[5][3] == "not measured"


@pytest.mark.parametrize("invalid", [{"c": "covered"}, {"c": "typo"}, {"": "gap"}, [], None])
def test_invalid_cannot_hunt_labels_are_rejected(saved, invalid):
    labels = {"case-a": {"behaviors": {"b": "covered"}, "cannot_hunt": invalid}}
    with pytest.raises(ValueError):
        scoreboard.measure(saved / "short", {"case-a": REPORT}, {}, labels=labels)
