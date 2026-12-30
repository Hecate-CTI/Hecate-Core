from __future__ import annotations

import atexit
from concurrent.futures import Future, TimeoutError as FuturesTimeoutError
from contextlib import contextmanager
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Set

import httpx

from hecate_agent.enrichment.constants import _KNOWN_PUBLISHER_DOMAINS
from hecate_agent.enrichment.result import OUTCOMES as ENRICHMENT_OUTCOMES
from hecate_agent.enrichment.result import classify_enrichment_result
from hecate_agent.core.data_rules import LabelledThreadPoolExecutor, require_outside
from hecate_agent.core.provenance import is_valid_ipv4, revision_reference_passage, trim_shell_tail
from hecate_agent.core.workspace import load_workspace_env

from hecate_agent.enrichment.providers.virustotal import (
    extract_vt_behavior_graph,
    query_vt_hash,
    query_vt_ip,
    query_vt_domain,
    query_vt_pdns_domain,
    query_vt_pdns_ip,
)
from hecate_agent.enrichment.providers.rdap import (
    query_rdap_domain,
    query_rdap_ip,
)
from hecate_agent.enrichment.providers.geoip import (
    query_geoip_ip,
)
from hecate_agent.enrichment.providers.greynoise import (
    extract_greynoise_context,
    query_greynoise_ip,
)
from hecate_agent.enrichment.providers.shodan_censys import (
    query_shodan_ip,
    query_censys_ip,
)
from hecate_agent.enrichment.providers.misp import (
    query_misp_indicator,
    expand_ttps,
)
from hecate_agent.enrichment.providers.shadowserver import (
    query_shadowserver_ip,
    query_shadowserver_hash,
)
from hecate_agent.enrichment.providers.abuseipdb import (
    query_abuseipdb_ip,
)
from hecate_agent.enrichment.providers.spur import (
    _SPUR_CACHE,
    _SPUR_CACHE_TTL,
    extract_spur_context,
    query_spur_ip,
)
from hecate_agent.enrichment.providers.threat_intel_feeds import (
    _FEODO_CACHE,
    _SSLBL_CACHE,
    query_threatfox,
    query_malwarebazaar,
    _get_feodo_ip_map,
    _get_sslbl_fingerprint_map,
    query_feodotracker_ip,
    query_sslbl_fingerprint,
)
from hecate_agent.enrichment.providers.anonymity import (
    _TOR_EXIT_CACHE,
    _TOR_EXIT_TTL,
    _get_tor_exit_nodes,
    is_tor_exit_node,
    _IPINFO_CACHE,
    _IPINFO_CACHE_TTL,
    extract_ipinfo_context,
    query_ipinfo_ip,
    query_anonymity_proxy_ip,
)
from hecate_agent.enrichment.providers.urlhaus import (
    query_urlhaus_url,
    query_urlhaus_host,
    query_urlhaus_payload,
)
from hecate_agent.enrichment.providers.urlscan import (
    _URLSCAN_CACHE,
    _URLSCAN_CACHE_TTL,
    extract_web_lure_payloads,
    query_urlscan_url,
    query_urlscan_domain,
    submit_urlscan_detonation,
    poll_urlscan_result,
    extract_http_transactions,
    generate_transaction_sigma_rules,
)
from hecate_agent.enrichment.providers.crtsh import (
    _CRTSH_CACHE,
    _CRTSH_CACHE_TTL,
    _SHARED_HOSTING_SUFFIXES,
    extract_sibling_domains_from_crtsh,
    query_crtsh_domain,
)
from hecate_agent.enrichment.providers.vulnerabilities import (
    query_epss,
    query_epss_batch,
    query_osv_vuln,
    query_vulncheck_cve,
    _fetch_msrc_document,
    query_msrc_cve,
)
from hecate_agent.enrichment.providers.otx import (
    query_otx_indicator,
    query_otx_ip,
    query_otx_domain,
    query_otx_hash,
    query_otx_cve,
    query_otx_pdns,
)
from hecate_agent.enrichment.providers.passive_dns import (
    _PDNS_CACHE,
    _PDNS_CACHE_TTL,
    _normalize_pdns_timestamp,
    _format_pdns_date,
    query_mnemonic_pdns,
    query_passive_dns,
    query_passive_dns_ip,
    query_passive_dns_domain,
)
from hecate_agent.enrichment.providers.sandboxes import (
    query_hybrid_analysis,
    query_triage_hash,
)

load_workspace_env()

logger = logging.getLogger(__name__)

__all__ = [
    "extract_indicators",
    "generate_enrichment_summary",
    "refang",
    "_get_apex_domain",
    "_setting",
    "_misp_verify_tls",
    "_KNOWN_PUBLISHER_DOMAINS",
    "httpx",
    "time",
    "logger",
    "extract_vt_behavior_graph",
    "query_vt_hash",
    "query_vt_ip",
    "query_vt_domain",
    "query_vt_pdns_domain",
    "query_vt_pdns_ip",
    "query_rdap_domain",
    "query_rdap_ip",
    "query_geoip_ip",
    "extract_greynoise_context",
    "query_greynoise_ip",
    "query_shodan_ip",
    "query_censys_ip",
    "query_misp_indicator",
    "expand_ttps",
    "query_shadowserver_ip",
    "query_shadowserver_hash",
    "query_abuseipdb_ip",
    "_SPUR_CACHE",
    "_SPUR_CACHE_TTL",
    "extract_spur_context",
    "query_spur_ip",
    "_FEODO_CACHE",
    "_SSLBL_CACHE",
    "query_threatfox",
    "query_malwarebazaar",
    "_get_feodo_ip_map",
    "_get_sslbl_fingerprint_map",
    "query_feodotracker_ip",
    "query_sslbl_fingerprint",
    "_TOR_EXIT_CACHE",
    "_TOR_EXIT_TTL",
    "_get_tor_exit_nodes",
    "is_tor_exit_node",
    "_IPINFO_CACHE",
    "_IPINFO_CACHE_TTL",
    "extract_ipinfo_context",
    "query_ipinfo_ip",
    "query_anonymity_proxy_ip",
    "query_urlhaus_url",
    "query_urlhaus_host",
    "query_urlhaus_payload",
    "_URLSCAN_CACHE",
    "_URLSCAN_CACHE_TTL",
    "extract_web_lure_payloads",
    "query_urlscan_url",
    "query_urlscan_domain",
    "submit_urlscan_detonation",
    "poll_urlscan_result",
    "extract_http_transactions",
    "generate_transaction_sigma_rules",
    "_CRTSH_CACHE",
    "_CRTSH_CACHE_TTL",
    "_SHARED_HOSTING_SUFFIXES",
    "extract_sibling_domains_from_crtsh",
    "query_crtsh_domain",
    "query_epss",
    "query_epss_batch",
    "query_osv_vuln",
    "query_vulncheck_cve",
    "_fetch_msrc_document",
    "query_msrc_cve",
    "query_otx_indicator",
    "query_otx_ip",
    "query_otx_domain",
    "query_otx_hash",
    "query_otx_cve",
    "query_otx_pdns",
    "_PDNS_CACHE",
    "_PDNS_CACHE_TTL",
    "_normalize_pdns_timestamp",
    "_format_pdns_date",
    "query_mnemonic_pdns",
    "query_passive_dns",
    "query_passive_dns_ip",
    "query_passive_dns_domain",
    "query_hybrid_analysis",
    "query_triage_hash",
    "get_provider_semaphore",
]


def _setting(name: str, default: str = "") -> str:
    """Read a credential or endpoint from the environment (loaded from .env by the CLI).

    Never hardcode these: the values below were once committed and pushed.
    """
    return os.environ.get(name, default)


def _misp_verify_tls() -> bool:
    """Verify MISP's certificate unless MISP_VERIFY_SSL=false (e.g. a local self-signed instance)."""
    return _setting("MISP_VERIFY_SSL", "true").lower() != "false"


logger = logging.getLogger(__name__)


def refang(value: str) -> str:
    """Undo report defanging ("hxxp", "[.]", "(.)", "[:]", "(:)", etc.) so values match real telemetry."""
    if not value or not isinstance(value, str):
        return ""
    v = value.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("(dot)", ".")
    v = v.replace("[:]", ":").replace("(:)", ":")
    return re.sub(r"\bhxxp", "http", v, flags=re.IGNORECASE)


def _get_apex_domain(domain: str) -> str:
    """Extract registrable apex domain (e.g. c2.evil.com -> evil.com)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return domain
    two_part_tlds = {
        "co.uk",
        "gov.uk",
        "ac.uk",
        "org.uk",
        "com.au",
        "net.au",
        "co.nz",
        "co.jp",
        "com.kg",
        "org.kg",
        "net.kg",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "com.br",
        "co.in",
        "com.tr",
        "co.za",
        "com.mx",
        "com.ar",
    }
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in two_part_tlds and len(parts) > 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_indicators(text: str) -> Dict[str, List[str]]:
    """Extract IPs, Domains, Hashes, and CVEs from text using regex, refanging first."""
    if not text:
        return {"ips": [], "hashes": [], "domains": [], "cves": []}
    clean_text = refang(text)
    tlds_list = [
        r"co\.uk",
        r"gov\.uk",
        r"ac\.uk",
        r"org\.uk",
        r"com\.au",
        r"net\.au",
        r"co\.nz",
        r"co\.jp",
        r"com\.kg",
        r"org\.kg",
        r"net\.kg",
        r"com\.cn",
        r"net\.cn",
        r"org\.cn",
        r"gov\.cn",
        r"com\.br",
        r"co\.in",
        r"com\.tr",
        r"co\.za",
        r"com\.mx",
        r"com\.ar",
        r"com",
        r"org",
        r"net",
        r"edu",
        r"gov",
        r"mil",
        r"info",
        r"biz",
        r"shop",
        r"top",
        r"xyz",
        r"site",
        r"online",
        r"club",
        r"vip",
        r"live",
        r"app",
        r"dev",
        r"pro",
        r"win",
        r"work",
        r"cloud",
        r"space",
        r"link",
        r"one",
        r"click",
        r"tech",
        r"store",
        r"news",
        r"blog",
        r"icu",
        r"fun",
        r"digital",
        r"security",
        r"agency",
        r"center",
        r"io",
        r"ai",
        r"me",
        r"cc",
        r"tv",
        r"to",
        r"is",
        r"pw",
        r"ws",
        r"uk",
        r"de",
        r"cn",
        r"ru",
        r"jp",
        r"kr",
        r"in",
        r"br",
        r"ca",
        r"au",
        r"fr",
        r"nl",
        r"se",
        r"no",
        r"fi",
        r"es",
        r"it",
        r"pl",
        r"ch",
        r"at",
        r"be",
        r"cz",
        r"ro",
        r"ua",
        r"za",
        r"mx",
        r"ar",
        r"cl",
        r"co",
        r"id",
        r"my",
        r"th",
        r"vn",
        r"ph",
        r"sg",
        r"nz",
        r"kg",
    ]
    tlds = "|".join(tlds_list)
    domain_re = rf"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{{0,61}}[a-zA-Z0-9])?\.)+(?:{tlds})\b(?!\.[a-zA-Z0-9])"
    indicators = {
        "ips": list(set(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", clean_text))),
        "hashes": [
            h
            for h in dict.fromkeys(re.findall(r"\b[a-fA-F0-9]{32,64}\b", clean_text))
            if not revision_reference_passage(clean_text, h)
        ],
        "domains": [
            d
            for d in set(re.findall(domain_re, clean_text, re.IGNORECASE))
            if not re.match(
                r"^(?:[A-Za-z0-9_-]+)\.(?:(?:Read|ReadWrite|Write|Manage|Send|Access)(?:\.[A-Za-z0-9_-]+)?|All|Directory|Selected)$",
                d,
                re.IGNORECASE,
            )
        ],
        "cves": list(
            dict.fromkeys(
                cve.upper()
                for cve in re.findall(
                    r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[2-9a-kmnp-z]{4}-[2-9a-kmnp-z]{4}-[2-9a-kmnp-z]{4})\b",
                    clean_text,
                    re.IGNORECASE,
                )
            )
        ),
    }
    # Filter out common false positives and private IPs. A dotted version
    # number has an address's shape: H-0830's NetScaler build "13.1.37.283".
    indicators["ips"] = [
        ip
        for ip in indicators["ips"]
        if is_valid_ipv4(ip)
        and not ip.startswith(
            (
                "127.",
                "10.",
                "192.168.",
                "172.16.",
                "172.17.",
                "172.18.",
                "172.19.",
                "172.20.",
                "172.21.",
                "172.22.",
                "172.23.",
                "172.24.",
                "172.25.",
                "172.26.",
                "172.27.",
                "172.28.",
                "172.29.",
                "172.30.",
                "172.31.",
                "0.0.0.0",
                "255.255.255.255",
            )
        )
    ]

    # Dynamically extract domains cited in reference/source/citation URLs
    dynamic_publishers: Set[str] = set()
    for ref_url in re.findall(
        r"(?:references?|sources?|see\s+also|read\s+more|link|url|via|courtesy|author|published\s+by|credit|report|research):\s*(https?://[^\s\)\],]+)",
        clean_text,
        re.IGNORECASE,
    ):
        m_host = re.match(r"https?://(?:www\.)?([^/:\s\)\],]+)", ref_url, re.IGNORECASE)
        if m_host:
            host = m_host.group(1).lower()
            dynamic_publishers.add(host)
            dynamic_publishers.add(_get_apex_domain(host))

    for m_host_match in re.finditer(
        r"https?://(?:www\.)?([^/:\s\)\],]+)(?:/[^\s\)\],]*(?:blog|research|threat-intel|advisory|advisories|security-center|posts?|articles?|news|publications?|topics/threat-intelligence)[^\s\)\],]*)",
        clean_text,
        re.IGNORECASE,
    ):
        host = m_host_match.group(1).lower()
        dynamic_publishers.add(host)
        dynamic_publishers.add(_get_apex_domain(host))

    for md_link in re.findall(
        r"\[(?:source|reference|report|link|article|read\s+more|blog)\]\((https?://[^\s\)]+)\)",
        clean_text,
        re.IGNORECASE,
    ):
        m_host = re.match(r"https?://(?:www\.)?([^/:\s\)]+)", md_link, re.IGNORECASE)
        if m_host:
            host = m_host.group(1).lower()
            dynamic_publishers.add(host)
            dynamic_publishers.add(_get_apex_domain(host))

    # A host the text only ever mentions as a markdown link target is a
    # citation, not infrastructure: reports hyperlink the advisories and
    # databases they cite and defang the indicators they publish. H-0830's
    # source linked nvd.nist.gov, www.cve.org and helpx.adobe.com, and all
    # three became IOC rules.
    link_targets = list(re.finditer(r"\]\((https?://[^\s)]+)\)", clean_text))
    unlinked_text = clean_text
    for link in reversed(link_targets):
        unlinked_text = unlinked_text[: link.start(1)] + unlinked_text[link.end(1) :]
    for link in link_targets:
        m_host = re.match(r"https?://([^/:\s)]+)", link.group(1), re.IGNORECASE)
        if m_host and m_host.group(1).lower() not in unlinked_text.lower():
            dynamic_publishers.add(m_host.group(1).lower())

    def _is_benign_or_publisher(d: str) -> bool:
        low = d.lower()
        if low.endswith(".local"):
            return True
        if low in _KNOWN_PUBLISHER_DOMAINS or low in dynamic_publishers:
            return True
        apex = _get_apex_domain(low)
        if apex in _KNOWN_PUBLISHER_DOMAINS or apex in dynamic_publishers:
            return True
        return False

    indicators["domains"] = [d.lower() for d in indicators["domains"] if not _is_benign_or_publisher(d)]

    raw_urls = re.findall(r'https?://[^\s<>"\'\)\]`]+', clean_text)
    filtered_urls = []
    for u in raw_urls:
        clean_u = trim_shell_tail(u.rstrip(".,;:)"))
        m_u_host = re.match(r"https?://(?:www\.)?([^/:\s\)\],]+)", clean_u, re.IGNORECASE)
        if m_u_host:
            u_host = m_u_host.group(1).lower()
            if _is_benign_or_publisher(u_host):
                continue
            if any(u_host.startswith(p) for p in ("127.", "10.", "192.168.", "172.", "0.0.0.0", "localhost")):
                continue
            filtered_urls.append(clean_u)

    indicators["urls"] = list(dict.fromkeys(filtered_urls))
    return indicators


class _EnrichmentTally:
    def __init__(
        self,
        sink: Dict[str, Dict[str, int]] | None,
        citations: List[Dict[str, str]] | None = None,
    ) -> None:
        import threading

        self._sink = sink
        self._citations = citations
        self._lock = threading.Lock()

    def __call__(self, service: str, result: str, observable: str = "", kind: str = "") -> str:
        outcome = classify_enrichment_result(result)  # reads EnrichmentResult.outcome when set
        with self._lock:
            if self._sink is not None:
                row = self._sink.setdefault(service, {"checked": 0, **{k: 0 for k in ENRICHMENT_OUTCOMES}})
                row["checked"] += 1
                row[outcome] += 1
                if outcome == "flagged":
                    row["found"] += 1
            if self._citations is not None and observable:
                self._citations.append(
                    {
                        "observable": observable,
                        "kind": kind or "observable",
                        "service": service,
                        "outcome": outcome,
                        "verdict": str(getattr(result, "verdict", "") or ""),
                    }
                )
        return result


_PROVIDER_SEMAPHORES: Dict[str, threading.Semaphore] = {}
_PROVIDER_SEMAPHORES_LOCK = threading.Lock()
_DEFAULT_PROVIDER_CONCURRENCY = 4
_DEFAULT_ENRICHMENT_TIMEOUT_SEC = 120.0
_DEFAULT_PROVIDER_TIMEOUT_SEC = 20.0
# Bound nested provider pools across simultaneous enrichment requests. The
# per-request pools below are intentionally short-lived and can each fan out.
_ENRICHMENT_CALL_SLOTS = threading.BoundedSemaphore(value=2)


def get_provider_semaphore(service: str, max_concurrent: int = _DEFAULT_PROVIDER_CONCURRENCY) -> threading.Semaphore:
    """Return a shared Semaphore bounding concurrent requests to an external provider."""
    with _PROVIDER_SEMAPHORES_LOCK:
        if service not in _PROVIDER_SEMAPHORES:
            _PROVIDER_SEMAPHORES[service] = threading.Semaphore(max_concurrent)
        return _PROVIDER_SEMAPHORES[service]


def _reset_provider_semaphores() -> None:
    """Reset provider semaphores (primarily for testing)."""
    with _PROVIDER_SEMAPHORES_LOCK:
        _PROVIDER_SEMAPHORES.clear()


def _query_provider_bounded(
    rec: _EnrichmentTally,
    service: str,
    query_fn: Callable[[], Any],
    observable: str,
    kind: str,
    limit: int = _DEFAULT_PROVIDER_CONCURRENCY,
) -> Any:
    sem = get_provider_semaphore(service, limit)
    with sem:
        res = query_fn()
    return rec(service, res, observable, kind)


def _positive_timeout(raw: str | None, default: float) -> float:
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _enrichment_budget() -> tuple[float, float]:
    """Return ``(overall_timeout_sec, per_provider_timeout_sec)`` from env."""
    overall = _positive_timeout(
        os.environ.get("HECATE_ENRICHMENT_TIMEOUT_SEC"),
        _DEFAULT_ENRICHMENT_TIMEOUT_SEC,
    )
    per_provider = _positive_timeout(
        os.environ.get("HECATE_ENRICHMENT_PROVIDER_TIMEOUT_SEC"),
        _DEFAULT_PROVIDER_TIMEOUT_SEC,
    )
    return overall, min(per_provider, overall)


def _deadline_remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


_SHARED_POOL_LOCK = threading.Lock()
_OUTER_POOL: LabelledThreadPoolExecutor | None = None
_INNER_POOL: LabelledThreadPoolExecutor | None = None


def _get_outer_pool() -> LabelledThreadPoolExecutor:
    """Bounded shared pool for per-indicator tasks (never waits on itself)."""
    global _OUTER_POOL
    with _SHARED_POOL_LOCK:
        if _OUTER_POOL is None:
            _OUTER_POOL = LabelledThreadPoolExecutor(max_workers=10, thread_name_prefix="hecate-enrich-ind")
        return _OUTER_POOL


def _get_inner_pool() -> LabelledThreadPoolExecutor:
    """Separate bounded shared pool for provider calls (prevents outer/inner deadlock)."""
    global _INNER_POOL
    with _SHARED_POOL_LOCK:
        if _INNER_POOL is None:
            _INNER_POOL = LabelledThreadPoolExecutor(max_workers=24, thread_name_prefix="hecate-enrich-prov")
        return _INNER_POOL


def _shutdown_shared_pools() -> None:
    global _OUTER_POOL, _INNER_POOL
    with _SHARED_POOL_LOCK:
        outer, inner = _OUTER_POOL, _INNER_POOL
        _OUTER_POOL = None
        _INNER_POOL = None
    for pool in (outer, inner):
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)


atexit.register(_shutdown_shared_pools)


@contextmanager
def _nonblocking_pool(max_workers: int) -> Iterator[LabelledThreadPoolExecutor]:
    """Thread pool that does not stall exit on hung provider calls."""
    pool = LabelledThreadPoolExecutor(max_workers=max_workers)
    try:
        yield pool
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _soft_future_result(future: Future[Any], timeout: float, *, label: str) -> Any:
    """Wait for a future with a hard timeout; return a soft-fail string on miss."""
    if timeout <= 0:
        future.cancel()
        logger.warning("Enrichment skipped %s: overall budget exhausted", label)
        return "Timed out (enrichment budget exhausted)"
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError:
        # This cancels work that is still queued. Running network calls are
        # bounded separately by provider request timeouts.
        future.cancel()
        logger.warning("Enrichment timed out waiting for %s after %.1fs", label, timeout)
        return f"Timed out after {timeout:.0f}s"
    except Exception as exc:
        logger.warning("Enrichment failed for %s: %s", label, exc)
        return f"Error: {exc}"


def _await_named_futures(
    futures: Dict[str, Future[Any]],
    *,
    deadline: float,
    per_provider_timeout: float,
) -> Dict[str, Any]:
    """Collect named provider futures against the shared enrichment deadline."""
    out: Dict[str, Any] = {}
    for key, fut in futures.items():
        timeout = min(per_provider_timeout, _deadline_remaining(deadline))
        out[key] = _soft_future_result(fut, timeout, label=key)
    return out


_INDICATOR_LABELS = {
    "hash": "Hash",
    "ip": "IP",
    "domain": "Domain",
    "url": "URL",
    "vulnerability": "Vulnerability",
}


def _await_indicator_futures(
    futures_by_item: Dict[Future[Any], str],
    ordered: List[str],
    *,
    deadline: float,
    kind: str,
) -> List[str]:
    """Collect per-indicator futures; each waits only for remaining overall budget."""
    item_to_fut = {item: fut for fut, item in futures_by_item.items()}
    label = _INDICATOR_LABELS.get(kind, kind.title())
    results: List[str] = []
    for item in ordered:
        fut = item_to_fut[item]
        result = _soft_future_result(fut, _deadline_remaining(deadline), label=f"{kind}:{item}")
        if isinstance(result, str) and result.startswith("Timed out"):
            results.append(f"- **{label} {item}**: {result}")
        else:
            results.append(result)
    return results


def generate_enrichment_summary(
    threat_intel: str,
    stats: Dict[str, Dict[str, int]] | None = None,
    citations: List[Dict[str, str]] | None = None,
) -> str:
    """Extract indicators and run OSINT lookups into a markdown summary.

    Optional ``stats`` / ``citations`` collect per-service outcomes.
    """
    indicators = extract_indicators(threat_intel)
    if not any(indicators.values()):
        return ""
    require_outside("indicator enrichment")

    if not _ENRICHMENT_CALL_SLOTS.acquire(blocking=False):
        logger.warning("Enrichment skipped because concurrent capacity is full")
        return "\n\n### 🛡️ Automated Threat Enrichment\n- Skipped: enrichment capacity is busy; retry this analysis later."

    try:
        return _generate_enrichment_summary_body(threat_intel, indicators, stats, citations)
    finally:
        _ENRICHMENT_CALL_SLOTS.release()


def _generate_enrichment_summary_body(
    threat_intel: str,
    indicators: Dict[str, List[str]],
    stats: Dict[str, Dict[str, int]] | None,
    citations: List[Dict[str, str]] | None,
) -> str:
    rec = _EnrichmentTally(stats, citations)
    overall_timeout, per_provider_timeout = _enrichment_budget()
    deadline = time.monotonic() + overall_timeout
    truncated = False

    summary = ["\n\n### 🛡️ Automated Threat Enrichment"]

    def process_hash(h: str) -> str:
        tasks = {
            "vt": ("VirusTotal", lambda: query_vt_hash(h)),
            "otx": ("OTX", lambda: query_otx_hash(h)),
            "ha": ("Hybrid Analysis", lambda: query_hybrid_analysis(h)),
            "triage": ("Triage", lambda: query_triage_hash(h)),
            "mb": ("MalwareBazaar", lambda: query_malwarebazaar(h)),
            "ss": ("Shadowserver", lambda: query_shadowserver_hash(h)),
            "sslbl": ("SSLBL", lambda: query_sslbl_fingerprint(h)),
            "urlhaus": ("URLhaus", lambda: query_urlhaus_payload(h)),
            "tf": ("ThreatFox", lambda: query_threatfox(h)),
            "misp": ("MISP", lambda: query_misp_indicator(h)),
        }
        pool = _get_inner_pool()
        futures = {
            key: pool.submit(_query_provider_bounded, rec, service, fn, h, "hash") for key, (service, fn) in tasks.items()
        }
        got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=per_provider_timeout)
        res = got["vt"]
        otx_res = got["otx"]
        ha_res = got["ha"]
        triage_res = got["triage"]
        mb_res = got["mb"]
        ss_hash_res = got["ss"]
        sslbl_res = got["sslbl"]
        urlhaus_res = got["urlhaus"]
        threatfox_res = got["tf"]
        misp_res = got["misp"]

        lines = [
            f"- **Hash {h}**:\n"
            f"  - *VirusTotal:* {res}\n"
            f"  - *OTX:* {otx_res}\n"
            f"  - *Hybrid Analysis:* {ha_res}\n"
            f"  - *Triage:* {triage_res}\n"
            f"  - *MalwareBazaar:* {mb_res}"
        ]
        if not str(ss_hash_res).startswith("No record on Shadowserver") and not str(ss_hash_res).startswith("Invalid hash"):
            lines.append(f"  - *Shadowserver:* {ss_hash_res}")
        if len(h) in (32, 40):
            lines.append(f"  - *SSLBL:* {sslbl_res}")
        if not str(urlhaus_res).startswith("No payload on URLhaus"):
            lines.append(f"  - *URLhaus:* {urlhaus_res}")
        lines.append(f"  - *ThreatFox:* {threatfox_res}")
        lines.append(f"  - *MISP:* {misp_res}")
        return "\n".join(lines)

    def process_ip(ip: str) -> str:
        tasks = {
            "geoip": ("GeoIP", lambda: query_geoip_ip(ip)),
            "rdap": ("RDAP", lambda: query_rdap_ip(ip)),
            "vt": ("VirusTotal", lambda: query_vt_ip(ip)),
            "otx": ("OTX", lambda: query_otx_ip(ip)),
            "feodo": ("Feodo", lambda: query_feodotracker_ip(ip)),
            "abuseipdb": ("AbuseIPDB", lambda: query_abuseipdb_ip(ip)),
            "anon": ("Tor/Proxy", lambda: query_anonymity_proxy_ip(ip)),
            "spur": ("Spur", lambda: query_spur_ip(ip)),
            "pdns": ("Passive DNS", lambda: query_passive_dns(ip)),
            "gn": ("GreyNoise", lambda: query_greynoise_ip(ip)),
            "shodan": ("Shodan", lambda: query_shodan_ip(ip)),
            "censys": ("Censys", lambda: query_censys_ip(ip)),
            "ss": ("Shadowserver", lambda: query_shadowserver_ip(ip)),
            "tf": ("ThreatFox", lambda: query_threatfox(ip)),
            "misp": ("MISP", lambda: query_misp_indicator(ip)),
        }
        pool = _get_inner_pool()
        futures = {
            key: pool.submit(_query_provider_bounded, rec, service, fn, ip, "ip") for key, (service, fn) in tasks.items()
        }
        got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=per_provider_timeout)
        geoip_res = got["geoip"]
        rdap_ip_res = got["rdap"]
        vt_res = got["vt"]
        otx_res = got["otx"]
        feodo_res = got["feodo"]
        abuseipdb_res = got["abuseipdb"]
        anon_res = got["anon"]
        spur_res = got["spur"]
        pdns_res = got["pdns"]
        gn_res = got["gn"]
        shodan_res = got["shodan"]
        censys_res = got["censys"]
        ss_ip_res = got["ss"]
        threatfox_res = got["tf"]
        misp_res = got["misp"]

        lines = [
            f"- **IP {ip}**:\n"
            f"  - *GeoIP:* {geoip_res}\n"
            f"  - *RDAP (IP):* {rdap_ip_res}\n"
            f"  - *VirusTotal:* {vt_res}\n"
            f"  - *OTX:* {otx_res}\n"
            f"  - *Feodo:* {feodo_res}\n"
            f"  - *AbuseIPDB:* {abuseipdb_res}"
        ]
        if anon_res and not str(anon_res).startswith("Private") and not str(anon_res).startswith("Invalid"):
            lines.append(f"  - *Tor/Proxy:* {anon_res}")
        if not str(spur_res).startswith("SPUR_API_KEY not configured"):
            lines.append(f"  - *Spur:* {spur_res}")
        if not str(pdns_res).startswith("No passive DNS records found"):
            lines.append(f"  - *Passive DNS:* {pdns_res}")
        if (
            not str(ss_ip_res).startswith("No ASN record")
            and not str(ss_ip_res).startswith("Private")
            and not str(ss_ip_res).startswith("Invalid")
        ):
            lines.append(f"  - *Shadowserver:* {ss_ip_res}")
        lines.extend(
            [
                f"  - *GreyNoise:* {gn_res}",
                f"  - *Shodan:* {shodan_res}",
                f"  - *Censys:* {censys_res}",
                f"  - *ThreatFox:* {threatfox_res}",
                f"  - *MISP:* {misp_res}",
            ]
        )
        return "\n".join(lines)

    def process_domain(d: str) -> str:
        tasks = {
            "vt": ("VirusTotal", lambda: query_vt_domain(d)),
            "otx": ("OTX", lambda: query_otx_domain(d)),
            "rdap": ("RDAP", lambda: query_rdap_domain(d)),
            "urlscan": ("URLScan", lambda: query_urlscan_domain(d)),
            "crtsh": ("crt.sh", lambda: query_crtsh_domain(d)),
            "pdns": ("Passive DNS", lambda: query_passive_dns(d)),
            "urlhaus": ("URLhaus", lambda: query_urlhaus_host(d)),
            "tf": ("ThreatFox", lambda: query_threatfox(d)),
            "misp": ("MISP", lambda: query_misp_indicator(d)),
        }
        pool = _get_inner_pool()
        futures = {
            key: pool.submit(_query_provider_bounded, rec, service, fn, d, "domain")
            for key, (service, fn) in tasks.items()
        }
        got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=per_provider_timeout)
        vt_res = got["vt"]
        otx_res = got["otx"]
        rdap_res = got["rdap"]
        urlscan_res = got["urlscan"]
        crtsh_res = got["crtsh"]
        pdns_res = got["pdns"]
        urlhaus_res = got["urlhaus"]
        threatfox_res = got["tf"]
        misp_res = got["misp"]

        lines = [f"- **Domain {d}**:\n  - *VirusTotal:* {vt_res}\n  - *OTX:* {otx_res}\n  - *RDAP (domain):* {rdap_res}"]
        if not str(urlscan_res).startswith("Not indexed on URLScan"):
            lines.append(f"  - *URLScan:* {urlscan_res}")
        if not str(crtsh_res).startswith("No certificates found on crt.sh"):
            lines.append(f"  - *crt.sh:* {crtsh_res}")
        if not str(pdns_res).startswith("No passive DNS records found"):
            lines.append(f"  - *Passive DNS:* {pdns_res}")
        if not str(urlhaus_res).startswith("Not listed on URLhaus"):
            lines.append(f"  - *URLhaus:* {urlhaus_res}")
        lines.append(f"  - *ThreatFox:* {threatfox_res}")
        lines.append(f"  - *MISP:* {misp_res}")
        return "\n".join(lines)

    def process_url(u: str) -> str:
        tasks = {
            "urlscan": ("URLScan", lambda: query_urlscan_url(u)),
            "urlhaus": ("URLhaus", lambda: query_urlhaus_url(u)),
            "tf": ("ThreatFox", lambda: query_threatfox(u)),
            "misp": ("MISP", lambda: query_misp_indicator(u)),
        }
        pool = _get_inner_pool()
        futures = {
            key: pool.submit(_query_provider_bounded, rec, service, fn, u, "url") for key, (service, fn) in tasks.items()
        }
        got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=per_provider_timeout)
        urlscan_res = got["urlscan"]
        urlhaus_res = got["urlhaus"]
        threatfox_res = got["tf"]
        misp_res = got["misp"]

        return (
            f"- **URL {u}**:\n"
            f"  - *URLScan:* {urlscan_res}\n"
            f"  - *URLhaus:* {urlhaus_res}\n"
            f"  - *ThreatFox:* {threatfox_res}\n"
            f"  - *MISP:* {misp_res}"
        )

    hashes = indicators["hashes"][:5]
    ips = indicators["ips"][:5]
    domains = indicators["domains"][:5]
    urls = indicators.get("urls", [])[:5]

    executor = _get_outer_pool()
    hash_futures = {executor.submit(process_hash, h): h for h in hashes}
    ip_futures = {executor.submit(process_ip, ip): ip for ip in ips}
    domain_futures = {executor.submit(process_domain, d): d for d in domains}
    url_futures = {executor.submit(process_url, u): u for u in urls}

    summary.extend(_await_indicator_futures(hash_futures, hashes, deadline=deadline, kind="hash"))
    summary.extend(_await_indicator_futures(ip_futures, ips, deadline=deadline, kind="ip"))
    summary.extend(_await_indicator_futures(domain_futures, domains, deadline=deadline, kind="domain"))
    summary.extend(_await_indicator_futures(url_futures, urls, deadline=deadline, kind="url"))

    if _deadline_remaining(deadline) <= 0:
        truncated = True

    cve_list = indicators.get("cves", [])[:5]
    if cve_list and _deadline_remaining(deadline) > 0:
        epss_batch = query_epss_batch(cve_list)

        def process_cve(cve: str) -> str:
            epss_res = rec("EPSS", epss_batch.get(cve, "No EPSS score published."), cve, "cve")
            tasks = {
                "otx": ("OTX", lambda: query_otx_cve(cve)),
                "misp": ("MISP", lambda: query_misp_indicator(cve)),
                "osv": ("OSV.dev", lambda: query_osv_vuln(cve)),
                "vulncheck": ("VulnCheck", lambda: query_vulncheck_cve(cve)),
                "msrc": ("MSRC", lambda: query_msrc_cve(cve)),
            }
            pool = _get_inner_pool()
            futures = {
                key: pool.submit(_query_provider_bounded, rec, service, fn, cve, "cve")
                for key, (service, fn) in tasks.items()
            }
            got = _await_named_futures(futures, deadline=deadline, per_provider_timeout=per_provider_timeout)
            otx_res = got["otx"]
            misp_res = got["misp"]
            osv_res = got["osv"]
            vulncheck_res = got["vulncheck"]
            msrc_res = got["msrc"]

            return (
                f"- **Vulnerability {cve}**:\n"
                f"  - *EPSS:* {epss_res}\n"
                f"  - *VulnCheck:* {vulncheck_res}\n"
                f"  - *MSRC:* {msrc_res}\n"
                f"  - *OSV.dev:* {osv_res}\n"
                f"  - *OTX:* {otx_res}\n"
                f"  - *MISP:* {misp_res}"
            )

        cve_pool = _get_outer_pool()
        cve_futures = {cve_pool.submit(process_cve, cve): cve for cve in cve_list}
        summary.extend(_await_indicator_futures(cve_futures, cve_list, deadline=deadline, kind="vulnerability"))
    elif cve_list:
        truncated = True
        for cve in cve_list:
            summary.append(f"- **Vulnerability {cve}**: Timed out (enrichment budget exhausted)")

    if _deadline_remaining(deadline) <= 0:
        truncated = True
    if truncated:
        summary.append(
            f"\n*Enrichment truncated after {overall_timeout:.0f}s overall budget "
            f"(per-provider cap {per_provider_timeout:.0f}s).*"
        )
        logger.warning(
            "Enrichment hit hard deadline (overall=%.0fs per_provider=%.0fs)",
            overall_timeout,
            per_provider_timeout,
        )

    final_output = ""
    if len(summary) > 1:
        final_output += "\n".join(summary)

    if citations:
        from hecate_agent.enrichment.result import render_enrichment_citations

        rendered = render_enrichment_citations(citations)
        if rendered:
            final_output = rendered + "\n\n" + final_output

    ttp_summary = expand_ttps(threat_intel)
    if ttp_summary:
        final_output += "\n" + ttp_summary

    return final_output
