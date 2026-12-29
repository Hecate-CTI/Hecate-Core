"""The comparison's shared checks and its shuffled review file. No model is called."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evals" / "compare"))

import checks  # noqa: E402
import review  # noqa: E402

REPORT = "The loader ran\nschtasks /create /tn Updater every 15 minutes."
TASK = 'process where event.type == "start" and process.command_line : "*Updater*"'


def test_a_sound_hunt_passes_every_check():
    pytest.importorskip("eql")
    found = checks.check({"query": TASK, "quote": "ran schtasks /create"}, REPORT)
    assert found == {"parses": True, "parse_error": None, "unknown_fields": [], "quote_in_report": True}


def test_each_fault_is_found():
    pytest.importorskip("eql")
    assert checks.check({"query": "process where and"}, REPORT)["parses"] is False
    assert checks.check({"query": 'any where acme.thing == "x"'}, REPORT)["unknown_fields"] == ["acme.thing"]
    assert not checks.check({"query": TASK, "quote": "the loader slept"}, REPORT)["quote_in_report"]
    assert not checks.check({"query": TASK}, REPORT)["quote_in_report"]


def test_dotted_text_inside_a_value_is_not_a_field():
    query = 'network where dns.question.name : "evil.example.com" and process.name : """a.b"""'
    assert checks.used_fields(query) == {"dns.question.name", "process.name"}


def test_layout_does_not_show_where_a_query_came_from():
    one = review.lay_out('process where a.b == "x  and y"   and (c.d == 1 or e.f == 2)')
    two = review.lay_out('process where\n  a.b == "x  and y"\n  and (c.d == 1\n or e.f == 2)')
    assert one == two
    assert '"x  and y"' in one


@pytest.fixture
def runs(tmp_path):
    def save(version, hunts):
        folder = tmp_path / "runs" / version / "case-a"
        folder.mkdir(parents=True)
        result = {"version": version, "case": "case-a", "outcome": "ok", "hunts": hunts, "not_covered": []}
        (folder / "result.json").write_text(json.dumps(result))

    save("prompt", [{"title": "P title", "query": TASK, "quote": "q"}, {"title": "x", "query": 'file where file.name : "p"'}])
    save("hecate-sonnet", [{"title": "S title", "query": TASK.replace(" and ", "\n  and ")}, {"title": "y", "query": TASK}])
    save("hecate-local", [{"title": "L title", "query": 'file where file.name : "l"'}])
    return tmp_path / "runs"


def test_the_review_file_has_no_sign_of_the_version(runs):
    sheet, key = review.build(runs, {"case-a": REPORT}, seed=7)
    assert not re.search(r"hecate|sonnet|local|prompt|title|qwen|claude", sheet, re.I)
    assert sheet.count("\nMark: ") == len(key["items"]) == 3


def test_a_query_from_two_versions_is_marked_once_and_counts_for_both(runs):
    _, key = review.build(runs, {"case-a": REPORT}, seed=7)
    shared = [item for item in key["items"].values() if len(item["from"]) > 1]
    assert [sorted({f["version"] for f in item["from"]}) for item in shared] == [["hecate-sonnet", "prompt"]]


def test_marks_are_counted_per_version(runs):
    sheet, key = review.build(runs, {"case-a": REPORT}, seed=7)
    marked = sheet.replace("Mark: ", "Mark: run as is")
    counts = review.score(marked, key)
    assert counts["prompt"] == {"run as is": 2}
    assert counts["hecate-local"] == {"run as is": 1}


def test_an_unclear_or_missing_mark_is_an_error(runs):
    sheet, key = review.build(runs, {"case-a": REPORT}, seed=7)
    with pytest.raises(ValueError, match="H-?0?1"):
        review.score(sheet, key)
