"""EPSS, OSV, VulnCheck KEV, and Microsoft MSRC vulnerability intelligence provider."""

from __future__ import annotations

from hecate_agent.enrichment.result import report

from collections import OrderedDict
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from hecate_agent.core.http_pool import pooled_get


logger = logging.getLogger(__name__)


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


def query_epss(cve: str) -> str:
    """Query FIRST EPSS API for vulnerability exploit prediction probability and percentile."""
    clean_cve = cve.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,7}$", clean_cve):
        return report(f"Invalid CVE identifier '{cve}'.")
    try:
        url = f"https://api.first.org/data/v1/epss?cve={clean_cve}"
        resp = pooled_get(url, timeout=5.0)
        if resp.status_code == 200:
            data = resp.json().get("data", [])
            if data and isinstance(data, list):
                item = data[0]
                epss_val = float(item.get("epss", 0.0))
                perc_val = float(item.get("percentile", 0.0))
                date_val = item.get("date", "")
                epss_pct = epss_val * 100
                perc_pct = perc_val * 100
                if epss_val >= 0.70:
                    severity = "CRITICAL EXPLOIT PROBABILITY"
                elif epss_val >= 0.35:
                    severity = "HIGH EXPLOIT PROBABILITY"
                elif epss_val >= 0.10:
                    severity = "ELEVATED EXPLOIT PROBABILITY"
                else:
                    severity = "MODERATE/LOW EXPLOIT PROBABILITY"
                date_str = f" · Date: {date_val}" if date_val else ""
                return report(f"EPSS: {epss_pct:.2f}% ({severity}) · {perc_pct:.1f}th percentile{date_str}")
            return report(f"No EPSS score published for {clean_cve}.")
        return report(f"EPSS API HTTP {resp.status_code}")
    except Exception as e:
        return report(f"Error querying EPSS: {e}")


def query_epss_batch(cves: List[str]) -> Dict[str, str]:
    """Query FIRST EPSS API for multiple CVEs in a single HTTP request."""
    valid_cves = [c.strip().upper() for c in cves if re.match(r"^CVE-\d{4}-\d{4,7}$", c.strip().upper())]
    if not valid_cves:
        return {}
    results: Dict[str, str] = {}
    chunk = valid_cves[:30]
    try:
        url = f"https://api.first.org/data/v1/epss?cve={','.join(chunk)}"
        resp = pooled_get(url, timeout=7.0)
        if resp.status_code == 200:
            data = resp.json().get("data", [])
            for item in data:
                cve_id = item.get("cve", "").upper()
                if not cve_id:
                    continue
                epss_val = float(item.get("epss", 0.0))
                perc_val = float(item.get("percentile", 0.0))
                date_val = item.get("date", "")
                epss_pct = epss_val * 100
                perc_pct = perc_val * 100
                if epss_val >= 0.70:
                    severity = "CRITICAL EXPLOIT PROBABILITY"
                elif epss_val >= 0.35:
                    severity = "HIGH EXPLOIT PROBABILITY"
                elif epss_val >= 0.10:
                    severity = "ELEVATED EXPLOIT PROBABILITY"
                else:
                    severity = "MODERATE/LOW EXPLOIT PROBABILITY"
                date_str = f" · Date: {date_val}" if date_val else ""
                results[cve_id] = report(
                    f"EPSS: {epss_pct:.2f}% ({severity}) · {perc_pct:.1f}th percentile{date_str}",
                    "found",
                    facts={"epss": epss_val},
                )
        for c in chunk:
            if c not in results:
                results[c] = report(f"No EPSS score published for {c}.", "missing")
    except Exception as e:
        for c in chunk:
            results[c] = report(f"Error querying EPSS: {e}", "errors", error=str(e))
    return results


def query_osv_vuln(vuln_id: str) -> str:
    """Query OSV.dev (Google / OpenSSF Open Source Vulnerabilities) API for advisory details, affected packages, and severity."""
    clean_id = vuln_id.strip()
    if not clean_id:
        return report("Invalid vulnerability ID.", 'skipped')
    try:
        url = f"https://api.osv.dev/v1/vulns/{clean_id}"
        resp = pooled_get(url, timeout=5.0)
        if resp.status_code == 200:
            data = resp.json()
            summary = (data.get("summary") or "").strip()
            if not summary:
                details = (data.get("details") or "").strip()
                if details:
                    summary = details.split("\n")[0].strip()
            if summary and len(summary) > 120:
                summary = summary[:117] + "..."

            aliases = [a for a in data.get("aliases") or [] if isinstance(a, str) and a != clean_id]

            packages = []
            for aff in data.get("affected") or []:
                if isinstance(aff, dict):
                    pkg_info = aff.get("package") or {}
                    pname = pkg_info.get("name")
                    peco = pkg_info.get("ecosystem")
                    if pname:
                        formatted = f"{peco}:{pname}" if peco else str(pname)
                        if formatted not in packages:
                            packages.append(formatted)

            cvss = None
            for sev in data.get("severity") or []:
                if isinstance(sev, dict) and sev.get("score"):
                    cvss = sev.get("score")
                    break

            parts = []
            if summary:
                parts.append(f"Advisory: {summary}")
            if packages:
                pkg_str = ", ".join(packages[:3])
                if len(packages) > 3:
                    pkg_str += f" (+{len(packages) - 3} more)"
                parts.append(f"Affected: {pkg_str}")
            if aliases:
                parts.append(f"Aliases: {', '.join(aliases[:3])}")
            if cvss:
                parts.append(f"CVSS: {cvss}")

            return report(" | ".join(parts) if parts else "Advisory cataloged on OSV.dev.")
        elif resp.status_code == 404:
            return report("No open-source advisory on OSV.dev.", 'missing')
        return report(f"OSV.dev error: HTTP {resp.status_code}")
    except Exception as e:
        return report(f"Error querying OSV.dev: {e}")


def query_vulncheck_cve(cve: str) -> str:
    """Query VulnCheck KEV API for weaponization status, in-the-wild exploitation, and threat actors."""
    key = _setting("VULNCHECK_API_KEY")
    if not key:
        return report("VULNCHECK_API_KEY not configured.", 'unconfigured')

    clean_cve = cve.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,7}$", clean_cve):
        return report(f"Invalid CVE identifier '{cve}'.")

    headers = {
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
        "User-Agent": "Hecate-Agent/1.0",
    }
    try:
        url = f"https://api.vulncheck.com/v3/index/vulncheck-kev?cve={clean_cve}"
        resp = pooled_get(url, headers=headers, timeout=5.0)
        if resp.status_code == 200:
            data = resp.json().get("data") or []
            if not data:
                return report(f"Not listed in VulnCheck KEV ({clean_cve}).")
            item = data[0] if isinstance(data, list) else data
            exploit_type = item.get("exploit_type") or "Actively Exploited"
            actors = item.get("threat_actors") or []
            in_the_wild = bool(item.get("vulncheck_reported_exploitation", True))
            vendor = item.get("vendor") or ""
            product = item.get("product") or ""
            target = f"{vendor} {product}".strip()

            parts = [f"Status: {exploit_type} (in-the-wild: {in_the_wild})"]
            if target:
                parts.append(f"Target: {target}")
            if actors:
                parts.append(f"Threat Actors: {', '.join(actors[:3])}")
            return report(" · ".join(parts))
        elif resp.status_code == 404:
            return report(f"Not listed in VulnCheck KEV ({clean_cve}).")
        elif resp.status_code in (401, 403):
            return report("VulnCheck Auth Error (check VULNCHECK_API_KEY).", 'errors')
        elif resp.status_code == 429:
            return report("VulnCheck rate limit reached.", 'errors')
        return report(f"VulnCheck error: HTTP {resp.status_code}")
    except Exception as e:
        return report(f"Error querying VulnCheck: {e}")


_MSRC_DOC_CACHE_MAX = 16
_MSRC_DOC_TTL_SEC = 6 * 3600
_MSRC_UPDATES_TTL_SEC = 3600
_MSRC_LOCK = threading.Lock()
_MSRC_DOC_CACHE: OrderedDict[str, Tuple[float, Dict[str, Tuple[str, str, str, str]]]] = OrderedDict()
_MSRC_UPDATES_CACHE: Tuple[float, List[str]] | None = None


def _extract_msrc_index(data: Dict[str, Any]) -> Dict[str, Tuple[str, str, str, str]]:
    """Discard bulky CVRF JSON immediately, retaining only compact CVE summary tuples."""
    index: Dict[str, Tuple[str, str, str, str]] = {}
    for vuln in data.get("Vulnerability", []):
        if not isinstance(vuln, dict):
            continue
        cve_id = vuln.get("CVE")
        if not isinstance(cve_id, str) or not cve_id:
            continue
        title = vuln.get("Title", {}).get("Value", "") if isinstance(vuln.get("Title"), dict) else ""
        cvss = ""
        for score in vuln.get("CVSSScoreSets", []):
            if isinstance(score, dict) and score.get("BaseScore"):
                cvss = str(score.get("BaseScore"))
                break
        severity = ""
        exploitability = ""
        for threat in vuln.get("Threats", []):
            if not isinstance(threat, dict):
                continue
            desc = threat.get("Description", {}).get("Value", "") if isinstance(threat.get("Description"), dict) else ""
            if threat.get("Type") == 3 and not severity:
                severity = desc
            if "Exploited:" in desc or "Exploitation" in desc:
                exploitability = desc
        index[cve_id] = (title, cvss, severity, exploitability)
    return index


def _fetch_msrc_index(doc_id: str) -> Optional[Dict[str, Tuple[str, str, str, str]]]:
    now = time.monotonic()
    with _MSRC_LOCK:
        cached = _MSRC_DOC_CACHE.get(doc_id)
        if cached and (now - cached[0]) < _MSRC_DOC_TTL_SEC:
            _MSRC_DOC_CACHE.move_to_end(doc_id)
            return cached[1]
        if cached:
            _MSRC_DOC_CACHE.pop(doc_id, None)

    url = f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{doc_id}"
    resp = pooled_get(url, headers={"Accept": "application/json"}, timeout=8.0)
    if resp.status_code != 200:
        return None
    data = resp.json()
    if not isinstance(data, dict):
        return None
    index = _extract_msrc_index(data)
    with _MSRC_LOCK:
        _MSRC_DOC_CACHE[doc_id] = (time.monotonic(), index)
        _MSRC_DOC_CACHE.move_to_end(doc_id)
        while len(_MSRC_DOC_CACHE) > _MSRC_DOC_CACHE_MAX:
            _MSRC_DOC_CACHE.popitem(last=False)
    return index


def _fetch_msrc_update_ids() -> Tuple[Optional[List[str]], Optional[int]]:
    global _MSRC_UPDATES_CACHE
    now = time.monotonic()
    with _MSRC_LOCK:
        if _MSRC_UPDATES_CACHE and (now - _MSRC_UPDATES_CACHE[0]) < _MSRC_UPDATES_TTL_SEC:
            return _MSRC_UPDATES_CACHE[1], None

    updates_url = "https://api.msrc.microsoft.com/cvrf/v2.0/updates"
    resp = pooled_get(updates_url, headers={"Accept": "application/json"}, timeout=6.0)
    if resp.status_code != 200:
        return None, resp.status_code
    updates = resp.json().get("value") or []
    ids = [u["ID"] for u in updates if isinstance(u, dict) and isinstance(u.get("ID"), str)]
    with _MSRC_LOCK:
        _MSRC_UPDATES_CACHE = (time.monotonic(), ids)
    return ids, None


def _clear_msrc_cache() -> None:
    global _MSRC_UPDATES_CACHE
    with _MSRC_LOCK:
        _MSRC_DOC_CACHE.clear()
        _MSRC_UPDATES_CACHE = None


def _fetch_msrc_document(doc_id: str) -> Dict[str, Any]:
    """Compatibility wrapper returning the compact CVE index (never raw CVRF JSON)."""
    return dict(_fetch_msrc_index(doc_id) or {})


_fetch_msrc_document.cache_clear = _clear_msrc_cache  # type: ignore[attr-defined]


def query_msrc_cve(cve: str) -> str:
    """Query Microsoft Security Response Center (MSRC) for vulnerability severity, exploitability, and impact."""
    clean_cve = cve.strip().upper()
    m = re.match(r"^CVE-(\d{4})-\d{4,7}$", clean_cve)
    if not m:
        return report(f"Invalid CVE identifier '{cve}'.")
    year = m.group(1)

    try:
        update_ids, err_status = _fetch_msrc_update_ids()
        if err_status is not None or update_ids is None:
            return report(f"MSRC API error (HTTP {err_status})")
        matching_docs = [doc_id for doc_id in update_ids if doc_id.startswith(year)]
        for doc_id in matching_docs[:12]:
            index = _fetch_msrc_index(doc_id)
            if not index:
                continue
            entry = index.get(clean_cve)
            if entry is not None:
                title, cvss, severity, exploitability = entry
                parts = [f"MSRC: {title}"]
                if severity:
                    parts.append(f"Severity: {severity}")
                if cvss:
                    parts.append(f"CVSS: {cvss}")
                if exploitability:
                    parts.append(f"Exploitability: {exploitability}")
                return report(" · ".join(parts))
        return report(f"Not listed in Microsoft Security Updates ({clean_cve}).")
    except Exception as e:
        return report(f"Error querying MSRC: {e}")


