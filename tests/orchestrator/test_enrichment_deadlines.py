"""Hard enrichment deadlines: overall budget + per-provider timeouts, fail soft."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor

import pytest

from hecate_agent.orchestrator import enrichment
from hecate_agent.orchestrator.enrichment import (
    _await_named_futures,
    _enrichment_budget,
    _nonblocking_pool,
    _soft_future_result,
    generate_enrichment_summary,
)


def test_enrichment_budget_reads_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_ENRICHMENT_TIMEOUT_SEC", "45")
    monkeypatch.setenv("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC", "7")
    assert _enrichment_budget() == (45.0, 7.0)


def test_enrichment_budget_caps_provider_to_overall(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_ENRICHMENT_TIMEOUT_SEC", "10")
    monkeypatch.setenv("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC", "30")
    assert _enrichment_budget() == (10.0, 10.0)


def test_enrichment_budget_rejects_non_positive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_ENRICHMENT_TIMEOUT_SEC", "0")
    monkeypatch.setenv("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC", "-3")
    overall, per_provider = _enrichment_budget()
    assert overall == enrichment._DEFAULT_ENRICHMENT_TIMEOUT_SEC
    assert per_provider == enrichment._DEFAULT_PROVIDER_TIMEOUT_SEC


def test_soft_future_result_returns_timeout_string() -> None:
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut: Future[str] = pool.submit(time.sleep, 2.0)
        result = _soft_future_result(fut, 0.05, label="slow")
    assert result == "Timed out after 0s"


def test_soft_future_result_skips_when_budget_exhausted() -> None:
    fut: Future[str] = Future()
    assert _soft_future_result(fut, 0.0, label="late") == "Timed out (enrichment budget exhausted)"
    assert fut.cancelled()


def test_await_named_futures_respects_deadline() -> None:
    def _hang() -> str:
        time.sleep(5.0)
        return "late"

    deadline = time.monotonic() + 0.2
    with _nonblocking_pool(max_workers=2) as pool:
        futures = {
            "fast": pool.submit(lambda: "ok"),
            "slow": pool.submit(_hang),
        }
        got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=5.0)

    assert got["fast"] == "ok"
    assert str(got["slow"]).startswith("Timed out")


def test_generate_enrichment_summary_fails_soft_on_hung_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HECATE_ENRICHMENT_TIMEOUT_SEC", "2")
    monkeypatch.setenv("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC", "0.3")

    for name in dir(enrichment):
        if name.startswith("query_"):
            monkeypatch.setattr(enrichment, name, lambda *_a, **_k: "No record.")

    def _hang_vt(_ip: str) -> str:
        time.sleep(5.0)
        return "should not appear"

    monkeypatch.setattr(enrichment, "query_vt_ip", _hang_vt)
    monkeypatch.setattr(enrichment, "query_epss_batch", lambda cves: {})
    monkeypatch.setattr(enrichment, "expand_ttps", lambda text: "")

    started = time.monotonic()
    summary = generate_enrichment_summary("C2 at 45.9.148.10")
    elapsed = time.monotonic() - started

    assert elapsed < 1.5
    assert "IP 45.9.148.10" in summary
    assert "Timed out" in summary
    assert "should not appear" not in summary


def test_generate_enrichment_summary_overall_deadline_truncates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HECATE_ENRICHMENT_TIMEOUT_SEC", "0.5")
    monkeypatch.setenv("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC", "0.2")

    for name in dir(enrichment):
        if name.startswith("query_"):
            monkeypatch.setattr(enrichment, name, lambda *_a, **_k: "No record.")

    def _hang(_value: str) -> str:
        time.sleep(10.0)
        return "should not appear"

    # Hang every IP provider so the overall budget expires before CVE lookups.
    for name in (
        "query_geoip_ip",
        "query_rdap_ip",
        "query_vt_ip",
        "query_otx_ip",
        "query_feodotracker_ip",
        "query_abuseipdb_ip",
        "query_anonymity_proxy_ip",
        "query_spur_ip",
        "query_passive_dns",
        "query_greynoise_ip",
        "query_shodan_ip",
        "query_censys_ip",
        "query_shadowserver_ip",
        "query_threatfox",
        "query_misp_indicator",
    ):
        monkeypatch.setattr(enrichment, name, _hang)

    monkeypatch.setattr(enrichment, "query_epss_batch", lambda cves: {})
    monkeypatch.setattr(enrichment, "expand_ttps", lambda text: "")

    started = time.monotonic()
    summary = generate_enrichment_summary("C2 at 45.9.148.10 exploiting CVE-2026-58115")
    elapsed = time.monotonic() - started

    assert elapsed < 1.5
    assert "Enrichment truncated" in summary
    assert "CVE-2026-58115" in summary
    assert "Timed out (enrichment budget exhausted)" in summary
    assert "should not appear" not in summary
