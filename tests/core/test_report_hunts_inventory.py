"""Inventory wiring tests for report_hunts (runnable with or without eql installed)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hecate_agent.core import data_rules, report_hunts
from hecate_agent.core.field_inventory import (
    FIELD_INVENTORY_SCHEMA_VERSION,
    FieldEntry,
    FieldInventory,
)
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse

REPORT = "The actor downloaded the archive via SharePoint (FileDownloaded)."
QUOTE = "The actor downloaded the archive via SharePoint"


class _Replies(LLMProvider):
    provider_name = "test"
    model = "made-up"

    def __init__(self, *replies: object) -> None:
        self.replies = list(replies)
        self.asked: list[str] = []

    def complete(self, messages: list[dict[str, str]], max_tokens: int = 4096, temperature: float = 0.7) -> LLMResponse:
        self.asked.append(messages[-1]["content"])
        reply = self.replies.pop(0)
        text = reply if isinstance(reply, str) else json.dumps(reply)
        return LLMResponse(text=text, input_tokens=1, output_tokens=1, model=self.model, duration_ms=1, cost_usd=0.0)


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))


def _inventory(*names: str) -> FieldInventory:
    return FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="verified",
        draft=False,
        source="secret-customer-mapping.json",
        notes="DO-NOT-SEND-NOTE",
        fields={name: FieldEntry(type="keyword") for name in names},
    )


HAS = {"title": "Archive tool", "query": 'process where process.name == "7z.exe"', "quote": QUOTE}
LACKS = {"title": "Lookup", "query": 'network where dns.question.name == "a.example"', "quote": QUOTE}
FAULTY = {"title": "Faulty", "query": 'any where acme.secret_field == "x"', "quote": QUOTE}


def test_nothing_from_an_inventory_reaches_the_model() -> None:
    """A client's field list describes its systems, so it stays local, in the first call and the repair."""
    inventory = _inventory("process.name", "acme.secret_field")
    answers = {"hunts": [HAS, LACKS, FAULTY]}, {"hunts": [{"number": 1, **LACKS}]}
    with_it, without = _Replies(*answers), _Replies(*answers)
    with data_rules.job("public"):
        report_hunts.write_hunts(REPORT, with_it, inventory=inventory)
        report_hunts.write_hunts(REPORT, without)
        report_hunts.rewrite_hunt(REPORT, HAS, "Shorter.", again := _Replies({"hunts": [LACKS]}), inventory=inventory)
    assert with_it.asked == without.asked
    assert len(with_it.asked) == 2
    for text in again.asked + with_it.asked[:1]:
        assert "acme" not in text and "secret-customer" not in text and "DO-NOT-SEND" not in text


def test_a_hunt_that_needs_a_missing_field_becomes_a_gap_that_names_it() -> None:
    gap = {"behaviour": "Sleeping", "reason": "no field"}
    with data_rules.job("public"):
        found = report_hunts.write_hunts(
            REPORT, _Replies({"hunts": [HAS, LACKS], "not_covered": [gap]}), inventory=_inventory("process.name")
        )
    assert [hunt["title"] for hunt in found["hunts"]] == ["Archive tool"]
    assert found["not_covered"][0] == gap
    assert found["not_covered"][1]["behaviour"] == "Lookup"
    assert "dns.question.name" in found["not_covered"][1]["reason"]


def test_removing_a_field_moves_every_hunt_that_uses_it() -> None:
    def kept(*names: str) -> int:
        with data_rules.job("public"):
            answer = _Replies({"hunts": [HAS, LACKS]})
            return len(report_hunts.write_hunts(REPORT, answer, inventory=_inventory(*names))["hunts"])

    assert [kept("process.name", "dns.question.name"), kept("process.name"), kept("host.id")] == [2, 1, 0]


def test_a_rewrite_that_needs_a_missing_field_is_rejected_with_the_reason() -> None:
    with data_rules.job("public"):
        found = report_hunts.rewrite_hunt(
            REPORT, HAS, "Use DNS.", _Replies({"hunts": [LACKS]}), inventory=_inventory("process.name")
        )
    assert found["hunts"] == []
    assert "dns.question.name" in found["rejected"][0]["problems"][0]


def test_the_inventory_is_recorded_and_an_empty_one_is_refused() -> None:
    inventory = _inventory("process.name")
    with data_rules.job("public"):
        found = report_hunts.write_hunts(REPORT, _Replies({"hunts": [HAS]}), inventory=inventory)
        assert (found["inventory_status"], found["inventory_draft"]) == ("verified", False)
        saved = report_hunts.record(found["hunts"][0], "q", inventory=inventory)
        assert saved["inventory_status"] == "verified"
        assert "inventory_status" not in report_hunts.record(found["hunts"][0], "q")
        provider = _Replies()
        hidden = FieldEntry(type="text", searchable=False, indexed=False, enabled=False)
        empty = FieldInventory(
            schema_version=FIELD_INVENTORY_SCHEMA_VERSION, status="declared", draft=True, fields={"raw": hidden}
        )
        with pytest.raises(ValueError, match="no queryable fields"):
            report_hunts.write_hunts(REPORT, provider, inventory=empty)
        assert provider.asked == []


@pytest.mark.parametrize("rewrite", [False, True])
def test_prompt_hash_tracks_only_the_public_setup(monkeypatch: pytest.MonkeyPatch, rewrite: bool) -> None:
    def run(report: str = REPORT, note: str = "Shorter.", inventory: FieldInventory | None = None) -> str:
        provider = _Replies({"hunts": []})
        with data_rules.job("public"):
            if rewrite:
                result = report_hunts.rewrite_hunt(report, HAS, note, provider, inventory=inventory)
            else:
                result = report_hunts.write_hunts(report, provider, inventory=inventory)
        return result["prompt_sha256"]

    original = run()
    assert original == run()
    assert original == run(report="An unrelated report.")
    assert original == run(note="Check the name.")
    assert original == run(inventory=_inventory("process.name", "private.field"))
    updated = report_hunts.field_text() + " extra.field"
    monkeypatch.setattr(report_hunts, "field_text", lambda: updated)
    assert original != run()


@pytest.mark.parametrize("rewrite", [False, True])
def test_hash_and_repair_use_the_exact_field_text_sent(monkeypatch: pytest.MonkeyPatch, rewrite: bool) -> None:
    fields = "FIELDS\nprocess.name\n\nPublic field guidance.  \n"
    versions = iter([fields, "FIELDS\na.different.list"])
    monkeypatch.setattr(report_hunts, "field_text", lambda: next(versions))
    provider = _Replies({"hunts": [FAULTY]}, {"hunts": [{"number": 1, **HAS}]})
    with data_rules.job("public"):
        if rewrite:
            result = report_hunts.rewrite_hunt(REPORT, HAS, "Shorter.", provider)
            prompt = report_hunts.REWRITE
            shown = {"title": HAS["title"], "query": HAS["query"], "quotes": [QUOTE], "added": ""}
            old = json.dumps(shown, indent=1, ensure_ascii=False)
            parts = [f"HUNT\n{old}", "REVIEWER'S NOTE\nShorter."]
        else:
            result = report_hunts.write_hunts(REPORT, provider)
            prompt, parts = report_hunts.PROMPT, []
    first, repair = provider.asked
    shown = REPORT if rewrite else f"--- PART 1 ---\n{REPORT}"
    assert first == "\n\n".join([prompt, fields, *parts, f"REPORT\n{shown}"])
    assert repair.startswith(f"{report_hunts.REPAIR}\n\n{fields}\n\nHUNTS\n")
    assert result["prompt_sha256"] == report_hunts._sha256(prompt + report_hunts.REPAIR + fields)
