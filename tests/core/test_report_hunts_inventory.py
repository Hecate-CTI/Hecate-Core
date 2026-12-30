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
    build_draft_inventory_from_elastic_mapping,
)
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse

FIXTURE_MAPPING = Path(__file__).resolve().parents[1] / "fixtures" / "example_elastic_mapping.json"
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


def test_write_hunts_uses_inventory_queryable_fields_and_withholds_metadata() -> None:
    inv = build_draft_inventory_from_elastic_mapping(
        FIXTURE_MAPPING,
        source="secret-customer-mapping.json",
        notes="DO-NOT-SEND-NOTE",
    )
    good = {
        "title": "SharePoint download",
        "query": 'any where o365.audit.Operation == "FileDownloaded"',
        "quote": QUOTE,
    }
    bad = {
        "title": "Disabled field",
        "query": 'any where o365.audit.Parameters == "x"',
        "quote": QUOTE,
    }
    provider = _Replies(
        {"hunts": [good, bad], "not_covered": [], "context": []},
        {"hunts": [{"number": 1, **good}]},
    )
    with data_rules.job("public"):
        found = report_hunts.write_hunts(REPORT, provider, inventory=inv)

    # Prompt contains queryable fields only — never metadata or non-searchable fields.
    prompt_fields = provider.asked[0].split("FIELDS\n", 1)[1].split("\n\n", 1)[0].split()
    assert "o365.audit.Operation" in prompt_fields
    assert "o365.audit.Parameters" not in prompt_fields
    assert "winlog.event_data.raw_blob" not in prompt_fields
    assert "secret-customer-mapping.json" not in provider.asked[0]
    assert "DO-NOT-SEND-NOTE" not in provider.asked[0]
    assert "example-fictional-telemetry-2026.01" not in provider.asked[0]

    # Repair prompt received the non-searchable field error.
    assert "o365.audit.Parameters" in provider.asked[1]
    assert found["inventory_status"] == "declared"
    assert found["inventory_draft"] is True
    assert found["inventory_source_sha256"] == inv.source_sha256
    assert len(found["hunts"]) == 1
    assert found["hunts"][0]["unknown_fields"] == []

    rec = report_hunts.record(found["hunts"][0], good["query"] + "\n", inventory=inv)
    assert rec["inventory_status"] == "declared"
    assert rec["inventory_draft"] is True
    assert rec["inventory_source_sha256"] == inv.source_sha256


def test_check_hunt_and_rewrite_hunt_respect_inventory_and_reject_empty_queryable() -> None:
    inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="verified",
        draft=False,
        fields={"o365.audit.Operation": FieldEntry(type="keyword")},
    )
    hunt = {"title": "SharePoint", "query": 'any where process.name == "x"', "quote": QUOTE}
    checked = report_hunts.check_hunt(hunt, REPORT, fields=inv.queryable_fields())
    assert checked["unknown_fields"] == ["process.name"]

    good = {"title": "SharePoint", "query": 'any where o365.audit.Operation == "FileDownloaded"', "quote": QUOTE}
    provider = _Replies({"hunts": [good]})
    with data_rules.job("public"):
        rewritten = report_hunts.rewrite_hunt(REPORT, hunt, "Use O365 operation field.", provider, inventory=inv)
    assert rewritten["inventory_status"] == "verified"
    assert rewritten["inventory_draft"] is False
    assert rewritten["hunts"][0]["unknown_fields"] == []

    no_queryable = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        fields={"raw": FieldEntry(type="text", searchable=False, indexed=False, enabled=False)},
    )
    with pytest.raises(ValueError, match="no queryable fields"), data_rules.job("public"):
        report_hunts.write_hunts(REPORT, _Replies(), inventory=no_queryable)

    # Without inventory, metadata keys remain omitted for backwards compatibility.
    compat_rec = report_hunts.record(rewritten["hunts"][0], good["query"])
    assert "inventory_status" not in compat_rec
