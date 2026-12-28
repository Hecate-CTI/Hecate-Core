"""Regression tests for Batch 3 performance and memory fixes."""

from __future__ import annotations

from hecate_agent.core import attack_matrix
from hecate_agent.enrichment.cache import BoundedLRUCache
from hecate_agent.orchestrator import enrichment


def test_bounded_lru_cache_evicts_oldest_and_updates_recency() -> None:
    cache: BoundedLRUCache[str, int] = BoundedLRUCache(maxsize=2)
    cache["a"] = 1
    cache["b"] = 2
    assert cache.get("a") == 1  # refreshes "a"
    cache["c"] = 3  # evicts "b"
    assert "b" not in cache
    assert cache.get("a") == 1
    assert cache.get("c") == 3
    assert len(cache) == 2


def test_enrichment_shared_pools_are_distinct_and_reused() -> None:
    outer = enrichment._get_outer_pool()
    inner = enrichment._get_inner_pool()
    assert outer is enrichment._get_outer_pool()
    assert inner is enrichment._get_inner_pool()
    assert outer is not inner


def test_attack_group_alias_matcher_is_cached() -> None:
    groups = [
        {"id": "G0016", "name": "APT29", "aliases": ["Cozy Bear", "Midnight Blizzard"]},
        {"id": "G0007", "name": "APT28", "aliases": ["Fancy Bear"]},
    ]
    first = attack_matrix._get_group_alias_matcher(groups)
    second = attack_matrix._get_group_alias_matcher(groups)
    assert first is not None and second is not None
    assert first[1] is second[1]
    assert first[1].search("attributed to Midnight Blizzard") is not None
