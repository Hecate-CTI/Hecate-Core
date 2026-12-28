"""Tests for hecate_agent.core.hunt_catalog."""

from __future__ import annotations

from pathlib import Path

from hecate_agent.core.hunt_catalog import _source_metadata, _tokens, source_catalog


def test_source_metadata_indexes_markdown_urls_including_parens() -> None:
    text = "See [Advisory](https://example.test/advisory_(v2)/detail) and [Plain](https://example.test/report).\n"
    meta = _source_metadata(Path("H-0001.md"), text)
    assert "https://example.test/advisory_(v2)/detail" in meta["url"]
    assert "https://example.test/advisory_(v2" in meta["url"]
    assert "https://example.test/report" in meta["url"]


def test_source_metadata_indexes_cve_prefixes_and_caps_length() -> None:
    text = "Mentions CVE-2026-123456 and CVE-2026-" + ("9" * 50)
    meta = _source_metadata(Path("H-0002.md"), text)
    assert "CVE-2026-1234" in meta["cve"]
    assert "CVE-2026-12345" in meta["cve"]
    assert "CVE-2026-123456" in meta["cve"]
    assert max(len(item) for item in meta["cve"]) == 41


def test_tokens_emits_url_and_cve_pairs() -> None:
    data = {"url": ["https://example.test/a"], "cve": ["CVE-2026-1234"]}
    assert list(_tokens(data)) == [
        ("url", "https://example.test/a"),
        ("cve", "CVE-2026-1234"),
    ]


def test_source_catalog_refreshes_and_finds_candidates(tmp_path: Path) -> None:
    hunts = tmp_path / "hunts" / "2026" / "Q4"
    hunts.mkdir(parents=True)
    hunt = hunts / "H-0010.md"
    hunt.write_text(
        "Source: [Report](https://example.test/campaign) tracking CVE-2026-54321.\n",
        encoding="utf-8",
    )
    catalog = source_catalog(tmp_path / "hunts")
    assert catalog.lookup("url", "https://example.test/campaign") == [hunt]
    assert catalog.lookup("cve", "CVE-2026-5432") == [hunt]
    assert catalog.lookup("cve", "CVE-2026-9999") == []
