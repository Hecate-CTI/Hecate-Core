"""Hard enrichment deadlines: overall budget + per-provider timeouts, fail soft."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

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

    # Simulate one stalled IP lookup. Advance only the enrichment clock, by
    # exactly the time the real deadline logic allows the caller to wait.
    now = 100.0

    def stall(*, timeout: float) -> None:
        nonlocal now
        now += timeout
        raise TimeoutError

    pending = Mock(spec=Future)
    pending.result.side_effect = stall
    pool = Mock(spec=ThreadPoolExecutor)
    pool.submit.return_value = pending
    epss = Mock(return_value={})
    monkeypatch.setattr(enrichment, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(enrichment, "_get_outer_pool", lambda: pool)
    monkeypatch.setattr(enrichment, "query_epss_batch", epss)
    monkeypatch.setattr(enrichment, "expand_ttps", lambda text: "")

    summary = generate_enrichment_summary("C2 at 45.9.148.10 exploiting CVE-2026-58115")

    epss.assert_not_called()
    pool.submit.assert_called_once()
    pending.result.assert_called_once_with(timeout=0.5)
    pending.cancel.assert_called_once()
    assert "Enrichment truncated" in summary
    assert "IP 45.9.148.10**: Timed out" in summary
    assert "CVE-2026-58115**: Timed out (enrichment budget exhausted)" in summary
