"""Shared lazy forwarding helpers for enrichment providers.

Providers forward through ``hecate_agent.orchestrator.enrichment`` at call time
so tests that monkeypatch attributes on that module take effect.
"""

from __future__ import annotations

from typing import Set


def _setting(name: str, default: str = "") -> str:
    from hecate_agent.orchestrator import enrichment

    return enrichment._setting(name, default)


def _misp_verify_tls() -> bool:
    from hecate_agent.orchestrator import enrichment

    return enrichment._misp_verify_tls()


def refang(value: str) -> str:
    from hecate_agent.orchestrator import enrichment

    return enrichment.refang(value)


def _get_apex_domain(domain: str) -> str:
    from hecate_agent.orchestrator import enrichment

    return enrichment._get_apex_domain(domain)


def _get_known_publishers() -> Set[str]:
    from hecate_agent.orchestrator import enrichment

    return getattr(enrichment, "_KNOWN_PUBLISHER_DOMAINS", set())
