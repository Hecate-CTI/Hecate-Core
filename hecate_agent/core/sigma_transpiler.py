"""Multi-target EDR and SIEM Sigma query transpilation engine.

Transpiles vendor-agnostic Sigma rules (YAML) into native, copy-paste and
deployment-ready search queries for major enterprise EDRs and SIEMs:
- Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel (KQL)
- CrowdStrike Falcon (LogScale / Raptor / FDR) (CQL)
- Rapid7 InsightIDR (Log Entry Query Language - LEQL)
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import stat
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, ClassVar, Dict, Iterable, Iterator, List, Optional, cast
from weakref import WeakValueDictionary

import yaml

from hecate_agent.core.atomic_write import DEFAULT_FILE_MODE, atomic_write_text
from hecate_agent.core.native_fields import UnmappedFields, require_native_fields
from hecate_agent.core.query_validator import (
    QueryValidationResult,
    QueryValidator,
    ValidationIssue,
)

try:
    from sigma.backends.crowdstrike import LogScaleBackend
    from sigma.backends.elasticsearch import EqlBackend
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.sentinelone import SentinelOneBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
    from sigma.conversion.base import TextQueryBackend
    from sigma.conversion.state import ConversionState
    from sigma.pipelines.crowdstrike import crowdstrike_fdr_pipeline
    from sigma.pipelines.elasticsearch import ecs_windows
    from sigma.pipelines.microsoft365defender import microsoft_365_defender_pipeline
    from sigma.pipelines.sentinelone import sentinelone_pipeline
    from sigma.pipelines.splunk import splunk_windows_pipeline
    from sigma.processing.conditions import IncludeFieldCondition, LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import (
        AddConditionTransformation,
        FieldMappingTransformation,
        HashesFieldsDetectionItemTransformation,
    )
    from sigma.rule import SigmaRule

    PYSIGMA_AVAILABLE = True
except ImportError:
    PYSIGMA_AVAILABLE = False
    LogScaleBackend = None  # type: ignore
    KustoBackend = None  # type: ignore
    SplunkBackend = None  # type: ignore
    EqlBackend = None  # type: ignore
    SentinelOneBackend = None  # type: ignore
    SigmaCollection = None  # type: ignore
    TextQueryBackend = object  # type: ignore
    ConversionState = Any  # type: ignore
    SigmaRule = Any  # type: ignore
    ProcessingPipeline = Any  # type: ignore
    ProcessingItem = Any  # type: ignore
    FieldMappingTransformation = Any  # type: ignore
    HashesFieldsDetectionItemTransformation = Any  # type: ignore
    LogsourceCondition = Any  # type: ignore
    IncludeFieldCondition = Any  # type: ignore

logger = logging.getLogger(__name__)


def _ends_with_unescaped_dollar(pattern: str) -> bool:
    if not pattern.endswith("$"):
        return False
    prefix = pattern[:-1]
    return (len(prefix) - len(prefix.rstrip("\\"))) % 2 == 0


def _split_top_level_alt(pattern: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
            if i + 1 < len(pattern) and pattern[i + 1] == "^":
                i += 1
            if i + 1 < len(pattern) and pattern[i + 1] == "]":
                i += 1
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
    parts.append(pattern[start:])
    return parts


def _find_trailing_group(branch: str) -> tuple[int, str] | None:
    """Find a trailing unescaped '(...)' group using a forward char-class-aware scan."""
    if not branch.endswith(")"):
        return None
    stack: list[int] = []
    in_class = False
    i = 0
    n = len(branch)
    while i < n:
        ch = branch[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
            if i + 1 < n and branch[i + 1] == "^":
                i += 1
            if i + 1 < n and branch[i + 1] == "]":
                i += 1
        elif ch == "(":
            stack.append(i)
        elif ch == ")":
            if not stack:
                return None
            open_idx = stack.pop()
            if i == n - 1:
                return open_idx, branch[open_idx + 1 : i]
        i += 1
    return None


def _has_unescaped_anchor(pattern: str) -> bool:
    """True if pattern contains an unescaped '^' or '$' outside character classes."""
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
            if i + 1 < n and pattern[i + 1] == "^":
                i += 1
            if i + 1 < n and pattern[i + 1] == "]":
                i += 1
        elif ch in ("^", "$"):
            return True
        i += 1
    return False


def _rewrite_trailing_group(inner: str, *, anchored_end: bool) -> tuple[str, bool] | None:
    """Rewrite a trailing group containing '$' alternatives for Lucene full-string regex."""
    alts = _split_top_level_alt(inner)
    if not any(_has_unescaped_anchor(alt) for alt in alts):
        return None
    if any(alt.startswith("^") for alt in alts):
        return None
    has_empty = False
    plain_unanchored: list[str] = []
    mixed_alts: list[tuple[str, bool]] = []
    saw_special = False
    for alt in alts:
        if alt == "$":
            has_empty = True
            continue
        if _ends_with_unescaped_dollar(alt):
            saw_special = True
            mixed_alts.append((alt[:-1], True))
            continue
        nested = _find_trailing_group(alt)
        if nested is not None:
            rewritten_nested = _rewrite_trailing_group(nested[1], anchored_end=anchored_end)
            if rewritten_nested is not None:
                saw_special = True
                mixed_alts.append((alt[: nested[0]] + rewritten_nested[0], True))
                continue
        if _has_unescaped_anchor(alt):
            return None
        plain_unanchored.append(alt)
        mixed_alts.append((alt, anchored_end))
    if not saw_special and not has_empty:
        return None
    if anchored_end:
        rendered = [part for part, _ in mixed_alts]
        if not rendered:
            return "", True
        joined = "|".join(rendered)
        return (f"({joined})?" if has_empty else f"({joined})"), True
    if not saw_special and has_empty and plain_unanchored:
        return f"(({'|'.join(plain_unanchored)}).*)?", True
    rendered = [part if is_anchored else part + ".*" for part, is_anchored in mixed_alts]
    if not rendered:
        return "", True
    joined = "|".join(rendered)
    return (f"({joined})?" if has_empty else f"({joined})"), True


def _sigma_re_to_fullmatch(raw: str) -> str:
    """Convert Sigma substring regex semantics to Lucene full-string regex syntax."""
    rewritten: list[str] = []
    for branch in _split_top_level_alt(raw):
        has_start = branch.startswith("^")
        body = branch[1:] if has_start else branch
        has_end = _ends_with_unescaped_dollar(body)
        if has_end:
            body = body[:-1]
        trailing = _find_trailing_group(body)
        if trailing is not None:
            rewritten_tail = _rewrite_trailing_group(trailing[1], anchored_end=has_end)
            if rewritten_tail is not None:
                body = body[: trailing[0]] + rewritten_tail[0]
                has_end = has_end or rewritten_tail[1]
        if not has_end:
            body = body + ".*"
        if _has_unescaped_anchor(body):
            raise ValueError("Unsupported interior anchor in Elastic EQL regex")
        rewritten.append(body if has_start else ".*" + body)
    return "|".join(rewritten)


def _translate_lucene_regex(pattern: str) -> str:
    """Translate compatible PCRE constructs to Lucene RegExp or fail closed."""
    out: list[str] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("Trailing backslash in Elastic EQL regex")
            nxt = pattern[i + 1]
            if nxt == "d":
                out.append("0-9" if in_class else "[0-9]")
            elif nxt == "w":
                out.append("A-Za-z0-9_" if in_class else "[A-Za-z0-9_]")
            elif nxt == "s":
                out.append(r" \t\r\n\f" if in_class else r"[ \t\r\n\f]")
            elif nxt in ("D", "W", "S"):
                if in_class:
                    raise ValueError(f"Unsupported negated shorthand '\\{nxt}' inside character class in Elastic EQL regex")
                mapping = {"D": "[^0-9]", "W": "[^A-Za-z0-9_]", "S": r"[^ \t\r\n\f]"}
                out.append(mapping[nxt])
            elif not in_class and (nxt in ("b", "B", "A", "Z", "z") or nxt.isdigit()):
                raise ValueError(f"Unsupported Lucene regex construct '\\{nxt}'")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if in_class:
            out.append(ch)
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            out.append(ch)
            i += 1
            if i < n and pattern[i] == "^":
                out.append(pattern[i])
                i += 1
            if i < n and pattern[i] == "]":
                out.append(pattern[i])
                i += 1
            continue
        if ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            if i + 2 < n and pattern[i + 2] == ":":
                out.append("(")
                i += 3
                continue
            raise ValueError("Unsupported Lucene regex group construct '(?...)'")
        if ch in ("*", "+", "?", "}") and i + 1 < n and pattern[i + 1] == "?":
            raise ValueError("Unsupported lazy quantifier in Elastic EQL regex")
        out.append(ch)
        i += 1
    return "".join(out)


def _escape_control_chars(text: str) -> str:
    """Escape raw newline, tab, and other C0/DEL control characters in query literals."""
    out: list[str] = []
    for ch in text:
        if ch == "\n":
            out.append(r"\n")
        elif ch == "\r":
            out.append(r"\r")
        elif ch == "\t":
            out.append(r"\t")
        elif ch == "\b":
            out.append(r"\b")
        elif ch == "\f":
            out.append(r"\f")
        else:
            code = ord(ch)
            if code < 0x20 or code == 0x7F:
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
    return "".join(out)


def _escape_eql_regex(pattern: str) -> str:
    """Single-pass backslash-aware escaper for Lucene RegExp inside an EQL string."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt == '"':
                out.append(r"\\\"")
            elif nxt == "\\":
                out.append(r"\\\\")
            elif nxt in ("n", "r", "t", "f", "b"):
                out.append("\\" + nxt)
            elif ord(nxt) < 0x20 or ord(nxt) == 0x7F:
                out.append(r"\\" + _escape_control_chars(nxt))
            else:
                out.append(r"\\" + nxt)
            i += 2
            continue
        if ch == '"':
            out.append(r"\\\"")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(_escape_control_chars(ch))
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _escape_cql_regex(pattern: str) -> str:
    """Single-pass backslash-aware escaper for LogScale CQL '/.../' regex literals."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if ord(nxt) < 0x20 or ord(nxt) == 0x7F:
                out.append("\\" + _escape_control_chars(nxt))
            else:
                out.append("\\" + nxt)
            i += 2
            continue
        if ch == "/":
            out.append(r"\/")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(_escape_control_chars(ch))
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# Sysmon IDs are provider-specific. A Windows product alone does not imply Sysmon.
_SYSMON_EVENT_IDS = {"process_creation": 1, "file_event": 11, "network_connection": 3}
_SYSMON_SOURCE = (
    "("
    + " OR ".join(
        f'{field}="{pattern}"'
        for field in ("source", "sourcetype")
        for pattern in ("*Microsoft-Windows-Sysmon/Operational", "Sysmon", "*:Sysmon", "Sysmon:*")
    )
    + ")"
)
_NON_SYSMON = f"NOT {_SYSMON_SOURCE}"


def _scope_splunk_event(query: str, code: int, sysmon_only: bool) -> str:
    """Scope the whole base search without moving filters across SPL pipeline stages."""
    event = f"(EventCode={code} OR EventID={code})"
    guard = f"{_SYSMON_SOURCE} AND {event}" if sysmon_only else f"({_NON_SYSMON} OR {event})"
    base, pipe, stages = query.partition("\n|")
    if base.strip() not in {"", "*"}:
        guard += f" AND ({base})"
    return guard + pipe + stages


def _has_windows_os_predicate(query: str) -> bool:
    """True when an EQL query contains an unquoted host.os.type Windows filter."""
    pos = 0
    n = len(query)
    while pos < n:
        ch = query[pos]
        if ch == '"':
            pos += 1
            while pos < n:
                if query[pos] == "\\":
                    pos += 2
                    continue
                if query[pos] == '"':
                    pos += 1
                    break
                pos += 1
            continue
        if query.startswith("host.os.type", pos) and (pos == 0 or query[pos - 1] in " \t("):
            if re.match(r'host\.os\.type\s*(?::|==)\s*"windows"', query[pos:]):
                return True
        pos += 1
    return False


def _freeze_invalid_field_messages(pipeline: Any) -> Any:
    """Replace pySigma's mutating InvalidFieldTransformation for thread-safe caching."""
    if pipeline is None:
        return None
    from sigma.exceptions import SigmaTransformationError
    from sigma.processing.transformations.failure import DetectionItemFailureTransformation

    class _ImmutableInvalidFieldTransformation(DetectionItemFailureTransformation):
        def apply_detection_item(self, detection_item: Any) -> None:
            raise SigmaTransformationError(
                f"Invalid SigmaDetectionItem field name encountered: {detection_item.field}. {self.message}",
                source=detection_item.source,
            )

    for item in getattr(pipeline, "items", ()):
        transformation = getattr(item, "transformation", None)
        if transformation is not None and type(transformation).__name__ == "InvalidFieldTransformation":
            replacement = _ImmutableInvalidFieldTransformation(message=transformation.message)
            if hasattr(replacement, "set_processing_item"):
                replacement.set_processing_item(item)
            if hasattr(transformation, "_pipeline") and hasattr(replacement, "set_pipeline"):
                replacement.set_pipeline(transformation._pipeline)
            item.transformation = replacement
    return pipeline


_BACKEND_CACHE: Dict[str, Any] = {}
_CACHE_LOCK = threading.Lock()
# Only immutable query text is shared. Validation results and public result
# objects are rebuilt per call. The cache lives no longer than loaded backends.
_QUERY_CACHE: OrderedDict[tuple[Any, ...], str] = OrderedDict()
_QUERY_CACHE_LOCK = threading.RLock()
# Only concurrent requests retain their per-conversion lock. A weak registry
# keeps failed and oversized conversions from growing an unbounded lock table.
_QUERY_LOCKS: WeakValueDictionary[tuple[Any, ...], threading.RLock] = WeakValueDictionary()
# pySigma pipelines and backends keep the state of the conversion in progress,
# and they are cached, so two threads must never convert at the same time.
_CONVERSION_LOCK = threading.RLock()
MAX_QUERY_CACHE_ENTRIES = 256
MAX_CACHED_QUERY_BYTES = 262144

_ELASTIC_PROXY_MAPPING: Dict[str, str] = {
    # Custom ingestion only. _check_fields requires the caller to declare the destination.
    "cs-cookie": "http.request.headers.cookie",
    "c-useragent": "user_agent.original",
    "cs-user-agent": "user_agent.original",
    "cs-referrer": "http.request.referrer",
    "cs-method": "http.request.method",
    "sc-status": "http.response.status_code",
    "cs-host": "url.domain",
    "cs-uri-stem": "url.path",
    "cs-uri-query": "url.query",
    "c-ip": "source.ip",
    "c-uri": "url.original",
    "c-uri-stem": "url.path",
    "c-uri-query": "url.query",
    "c-uri-extension": "url.extension",
    "src_ip": "source.ip",
    "dst_ip": "destination.ip",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
}

_ELASTIC_LINUX_MAPPING: Dict[str, str] = {
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "CommandLine": "process.command_line",
    "ParentCommandLine": "process.parent.command_line",
    "CurrentDirectory": "process.working_directory",
    "User": "user.name",
    "ProcessId": "process.pid",
    "ParentProcessId": "process.parent.pid",
    "TargetFilename": "file.path",
    "DestinationIp": "destination.ip",
    "DestinationHostname": "destination.domain",
    "DestinationPort": "destination.port",
    "SourceIp": "source.ip",
    "SourcePort": "source.port",
    "Protocol": "network.transport",
    "QueryName": "dns.question.name",
    "Initiated": "network.direction",
}

#: Only fields whose ECS definition is the same thing. A container rule's Image may
#: be a program or a container image, so it is not mapped.
_ELASTIC_CONTAINER_MAPPING: Dict[str, str] = {
    "ContainerId": "container.id",
    "ContainerName": "container.name",
    "CommandLine": "process.command_line",
    "User": "user.name",
    "Namespace": "orchestrator.namespace",
    "Privileged": "container.security_context.privileged",
}

_SENTINEL_ASIM_DNS_MAPPING: Dict[str, str] = {
    "QueryName": "DnsQuery",
    "DestinationIp": "DstIpAddr",
    "SourceIp": "SrcIpAddr",
    "DestinationPort": "DstPortNumber",
    "SourcePort": "SrcPortNumber",
    "QueryType": "DnsQueryType",
    "QueryResults": "DnsResponseName",
    "ResponseCode": "DnsResponseCode",
}


_PATH_FIELDS = ("Image", "ParentImage", "TargetFilename", "CommandLine", "ParentCommandLine", "CurrentDirectory")


def _iter_detection_entries(detection: Any) -> Iterator[tuple[str, Any]]:
    """Yield (field_key, value) pairs from dict and list-of-dict selection blocks."""
    if not isinstance(detection, dict):
        return
    for block_name, block in detection.items():
        if block_name in {"condition", "timeframe"}:
            continue
        blocks = block if isinstance(block, list) else [block]
        for sub in blocks:
            if isinstance(sub, dict):
                yield from sub.items()


def _has_unix_path(detection: Any) -> bool:
    """Whether a process or file field in the detection holds a Unix path such as ``/bin/sh``."""
    for key, value in _iter_detection_entries(detection):
        if str(key).split("|", 1)[0] not in _PATH_FIELDS:
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and item.lstrip("*").startswith("/"):
                return True
    return False


ENDPOINT_CATEGORIES = frozenset(
    {"process_creation", "file_event", "image_load", "registry_event", "network_connection", "dns_query"}
)
#: Fields that only Windows records.
_WINDOWS_FIELDS = frozenset(
    {
        "OriginalFileName",
        "IntegrityLevel",
        "LogonId",
        "LogonGuid",
        # Security event 4624 and its relatives
        "TargetUserName",
        "SubjectUserName",
        "LogonType",
        "AuthenticationPackageName",
        "WorkstationName",
        "SubStatus",
    }
)
# Variables are named because percent-encoded text (%20a%20) looks like one.
_WINDOWS_TEXT_RE = re.compile(
    r"\.(?:exe|dll|ps1|bat|cmd|lnk|msi|scr|sys)\b"
    r"|%(?:(?:local)?appdata|temp|tmp|userprofile|public|programdata|programfiles|windir|systemroot|comspec)%"
    r"|^\*?(?:[A-Za-z]:)?\\|\w\\\w",
    re.I,
)
_WINDOWS_PATTERN_RE = re.compile(r"\\?\.(?:exe|dll|ps1|bat|lnk|msi)\b|\\\\", re.I)


def _windows_evidence(node: Any) -> bool:
    """Whether a selection holds a Windows path, program or Windows-only field.

    A regular expression's own escapes are not paths: ``curl\\s`` shows no OS.
    """
    if isinstance(node, list):
        return any(_windows_evidence(item) for item in node)
    if not isinstance(node, dict):
        return False
    for key, value in node.items():
        name, *modifiers = str(key).split("|")
        if name in _WINDOWS_FIELDS:
            return True
        if isinstance(value, dict) or (isinstance(value, list) and any(isinstance(v, dict) for v in value)):
            if _windows_evidence(value):
                return True
            continue
        pattern = _WINDOWS_PATTERN_RE if "re" in modifiers else _WINDOWS_TEXT_RE
        if any(pattern.search(item) for item in (value if isinstance(value, list) else [value]) if isinstance(item, str)):
            return True
    return False


def implied_os(category: str, detection: Any) -> str:
    """The OS a rule shows by itself: ``windows``, ``unix`` (Linux or macOS), or "" when it shows none or both."""
    if str(category).startswith("registry_"):
        return "windows"  # no other OS has a registry
    blocks = {name: block for name, block in detection.items() if name != "condition"} if isinstance(detection, dict) else {}
    windows, unix = _windows_evidence(blocks), _has_unix_path(detection)
    return "" if windows == unix else "windows" if windows else "unix"


_HEX_DIGEST_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)


def _strip_hash_wildcards_item() -> Any:
    """Strip stray leading/trailing wildcards left by pySigma 1.4 HashesFieldsDetectionItemTransformation."""
    from sigma.processing.transformations.base import DetectionItemTransformation
    from sigma.rule import SigmaDetection, SigmaDetectionItem
    from sigma.types import SigmaString

    class _StripHashWildcards(DetectionItemTransformation):
        def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
            cleaned: List[Any] = []
            changed = False
            for val in detection_item.value:
                core = str(val).strip("*")
                if core != str(val) and _HEX_DIGEST_RE.match(core):
                    cleaned.append(SigmaString(core))
                    changed = True
                else:
                    cleaned.append(val)
            if not changed:
                return None
            return SigmaDetection(
                detection_items=[
                    SigmaDetectionItem(
                        field=detection_item.field,
                        modifiers=[],
                        value=cleaned,
                        value_linking=detection_item.value_linking,
                    )
                ]
            )

    return ProcessingItem(
        transformation=_StripHashWildcards(),
        rule_conditions=[
            LogsourceCondition(category="process_creation"),
            LogsourceCondition(category="image_load"),
        ],
        rule_condition_linking=any,
        field_name_conditions=[IncludeFieldCondition(fields=["MD5", "SHA1", "SHA256"])],
    )


def _elastic_hash_items() -> List[Any]:
    """Split Sigma ``Hashes`` values into typed ECS hash fields."""
    return [
        ProcessingItem(
            transformation=HashesFieldsDetectionItemTransformation(valid_hash_algos=["MD5", "SHA1", "SHA256"]),
            rule_conditions=[
                LogsourceCondition(category="process_creation"),
                LogsourceCondition(category="image_load"),
            ],
            rule_condition_linking=any,
            # pySigma 1.4.x lacks field_to_parse filtering inside
            # HashesFieldsDetectionItemTransformation and parses every field
            # unless scoped here.
            field_name_conditions=[IncludeFieldCondition(fields=["Hashes", "Hash"])],
        ),
        _strip_hash_wildcards_item(),
        ProcessingItem(
            transformation=FieldMappingTransformation(
                {
                    "MD5": "process.hash.md5",
                    "SHA1": "process.hash.sha1",
                    "SHA256": "process.hash.sha256",
                }
            ),
            rule_conditions=[LogsourceCondition(category="process_creation")],
        ),
        ProcessingItem(
            transformation=FieldMappingTransformation(
                {
                    "MD5": "file.hash.md5",
                    "SHA1": "file.hash.sha1",
                    "SHA256": "file.hash.sha256",
                }
            ),
            rule_conditions=[LogsourceCondition(category="image_load")],
        ),
    ]


def _get_or_create_backend(key: str, builder: Callable[[], Any]) -> Any:
    """Thread-safe cached pySigma backend lookup to avoid re-compiling processing pipelines."""
    backend = _BACKEND_CACHE.get(key)
    if backend is None:
        with _CACHE_LOCK:
            backend = _BACKEND_CACHE.get(key)
            if backend is None:
                backend = builder()
                _BACKEND_CACHE[key] = backend
    return backend


def clear_backend_cache() -> None:
    """Invalidate converted queries together with backend/pipeline instances."""
    with _QUERY_CACHE_LOCK, _CACHE_LOCK:
        _QUERY_CACHE.clear()
        _QUERY_LOCKS.clear()
        _BACKEND_CACHE.clear()


def write_query_if_changed(path: Path, query: str) -> bool:
    """Persist canonical native query text without touching an unchanged file."""
    content = query.strip() + "\n"
    try:
        if path.read_text(encoding="utf-8") == content:
            return False
    except (FileNotFoundError, UnicodeError):
        pass
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        mode = DEFAULT_FILE_MODE
    atomic_write_text(path, content, mode=mode)
    return True


def write_transpiled_queries(
    rule_path: Path,
    results: Dict[str, Any],
    *,
    prune_stale: bool = False,
) -> Iterator[Path]:
    """Yield valid artifacts as they are materialized, including unchanged files."""
    written_exts: set[str] = set()
    for result in results.values():
        if getattr(result, "success", False) and getattr(result, "query", None):
            path = rule_path.with_suffix(result.file_extension)
            write_query_if_changed(path, result.query)
            written_exts.add(result.file_extension)
            yield path
    if prune_stale:
        for meta in SigmaTranspiler.TARGET_METADATA.values():
            ext = meta["extension"]
            if ext not in written_exts:
                stale = rule_path.with_suffix(ext)
                if stale.exists():
                    stale.unlink()


def write_generated_rule(
    rule_path: Path,
    rule_yaml: str,
    results: Dict[str, Any],
    *,
    read: Callable[[Path], str] | None = None,
    write: Callable[[Path, str], None] | None = None,
    remove: Callable[[Path], None] | None = None,
) -> List[Path]:
    """Refresh a rule from a full conversion, rolling back completed writes on error.

    Workspace callers can supply their own descriptor-based file operations.
    Only an explicitly failed target can retire an existing translation.
    """
    if rule_path.suffix not in {".yml", ".yaml"} or rule_path.parent.is_symlink():
        raise ValueError("Expected a Sigma YAML file in a regular directory")
    other = rule_path.with_suffix(".yaml" if rule_path.suffix == ".yml" else ".yml")
    if other.exists() or other.is_symlink():
        raise ValueError("Two Sigma rules would share the same native filenames")
    targets = SigmaTranspiler.TARGET_METADATA
    desired: Dict[Path, str | None] = {}
    for target, result in results.items():
        if target not in targets or result.file_extension != targets[target]["extension"]:
            raise ValueError("Unexpected native query target or extension")
        query = (result.query or "").strip()
        if result.success and not query:
            raise ValueError("Empty native query reported as successful")
        desired[rule_path.with_suffix(result.file_extension)] = query + "\n" if result.success else None
    existing = [rule_path.with_suffix(meta["extension"]) for meta in targets.values()]
    if any(path.exists() for path in existing) and not any(desired.values()):
        raise ValueError("No native query compiled. Retaining the previous revision.")
    if any(path not in desired and (path.exists() or path.is_symlink()) for path in existing):
        raise ValueError("Incomplete conversion would leave stale native queries")
    desired[rule_path] = rule_yaml
    original: Dict[Path, str | None] = {}
    modes: Dict[Path, int] = {}
    for path in desired:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f"Unsafe generated artifact: {path.name}")
        original[path] = None
        if path.exists():
            original[path] = read(path) if read else path.read_bytes().decode("utf-8")
            modes[path] = stat.S_IMODE(path.stat().st_mode)

    def replace(path: Path, content: str | None) -> None:
        if content is None:
            if remove:
                remove(path)
            else:
                path.unlink(missing_ok=True)
        elif write:
            write(path, content)
        else:
            atomic_write_text(path, content, mode=modes.get(path, DEFAULT_FILE_MODE), newline="")

    changed: List[Path] = []
    try:
        for path, content in desired.items():
            if original[path] != content:
                replace(path, content)
                changed.append(path)
    except Exception:
        for path in reversed(changed):
            replace(path, original[path])
        raise
    return [rule_path, *(p for p in desired if p != rule_path and desired[p] is not None)]


_RAPID7_MAPPINGS: Dict[str, Dict[str, str]] = {
    "process_creation": {
        "Image": "process.exe_path",
        "CommandLine": "process.cmd_line",
        "OriginalFileName": "process.exe_file.orig_filename",
        "CurrentDirectory": "process.working_dir",
        "User": "process.username",
        "ProcessId": "process.pid",
        "Description": "process.exe_file.description",
        "Product": "process.exe_file.product_name",
        "FileVersion": "process.exe_file.version",
        "ParentImage": "parent_process.exe_path",
        "ParentCommandLine": "parent_process.cmd_line",
        "ParentProcessId": "parent_process.pid",
        "ParentUser": "parent_process.username",
    },
    # Firewall entries name no process.
    "network_connection": {
        "DestinationIp": "destination_address",
        "DestinationPort": "destination_port",
        "SourceIp": "source_address",
        "SourcePort": "source_port",
        "Protocol": "transport_protocol",
        "Initiated": "direction",
        "User": "user",
    },
    "dns_query": {"QueryName": "query", "User": "user"},
    # `process` holds only a program name, so a Sigma Image path has no equivalent.
    "file_event": {"TargetFilename": "file_path", "User": "user"},
    "authentication": {
        "TargetUserName": "destination_account",
        "WorkstationName": "source_asset",
        "IpAddress": "source_asset_address",
    },
    "proxy": {
        "c-uri": "url",
        "c-uri-stem": "url_path",
        "c-uri-query": "url_query",
        "c-useragent": "user_agent",
        "cs-host": "url_host",
        "cs-method": "http_method",
        "src_ip": "source_ip",
        "dst_ip": "destination_ip",
    },
}


def build_insight_idr_pipeline() -> Optional[Any]:
    """Map Sigma fields to Rapid7's log entry schemas, one mapping per log type.

    The names are listed in :mod:`hecate_agent.core.native_fields`, with their source.
    """
    if not PYSIGMA_AVAILABLE:
        return None
    return ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=FieldMappingTransformation(dict(mapping)),
                rule_conditions=[LogsourceCondition(category=category)],
            )
            for category, mapping in _RAPID7_MAPPINGS.items()
        ]
    )


def build_sentinelone_pipeline() -> Optional[Any]:
    """Build a SentinelOne processing pipeline patched for EndpointOS and network compatibility."""
    if not PYSIGMA_AVAILABLE or sentinelone_pipeline is None:
        return None
    try:
        pipeline = sentinelone_pipeline()
        for item in pipeline.items:
            if getattr(item, "identifier", None) == "s1_fail_field_not_supported":
                for cond in getattr(item, "field_name_conditions", []):
                    fields = getattr(cond, "fields", None)
                    if isinstance(fields, list):
                        # EndpointOS is set by sentinelone_pipeline itself; do NOT
                        # whitelist Sysmon's Initiated field, which S1QL lacks.
                        if "EndpointOS" not in fields:
                            fields.append("EndpointOS")
        return _freeze_invalid_field_messages(pipeline)
    except Exception as exc:
        logger.debug("Failed to build SentinelOne pipeline: %s", exc)
        return None


def build_crowdstrike_pipeline() -> Optional[Any]:
    """Extend CrowdStrike FDR pipeline with non-Windows field and event-type mappings."""
    if not PYSIGMA_AVAILABLE or crowdstrike_fdr_pipeline is None:
        return None
    fdr = crowdstrike_fdr_pipeline()
    extra = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=AddConditionTransformation({"#event_simpleName": "ProcessRollup2"}),
                rule_conditions=[
                    LogsourceCondition(category="process_creation", product="linux"),
                    LogsourceCondition(category="process_creation", product="macos"),
                ],
                rule_condition_linking=any,
            ),
            ProcessingItem(
                transformation=FieldMappingTransformation({"TargetFilename": "TargetFileName"}),
                rule_conditions=[LogsourceCondition(category="file_event")],
            ),
            ProcessingItem(
                transformation=FieldMappingTransformation(
                    {
                        "DestinationIp": "RemoteAddressIP4",
                        "DestinationPort": "RemotePort",
                        "SourceIp": "LocalAddressIP4",
                        "SourcePort": "LocalPort",
                        "Image": "ImageFileName",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="network_connection")],
                rule_condition_negation=False,
                rule_condition_linking=all,
            ),
            ProcessingItem(
                transformation=FieldMappingTransformation(
                    {
                        "QueryName": "DomainName",
                        "DestinationIp": "RemoteAddressIP4",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="dns_query")],
            ),
            ProcessingItem(
                transformation=AddConditionTransformation({"#event_simpleName": "DnsRequest"}),
                rule_conditions=[
                    LogsourceCondition(category="dns_query", product="linux"),
                    LogsourceCondition(category="dns_query", product="macos"),
                ],
                rule_condition_linking=any,
            ),
        ]
    )
    return fdr + extra


def _ip_literal_pattern(versions: set[int]) -> str:
    """Match plain address literals on text backends where /0 expands to '*'."""
    octet = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    ipv4 = f"({octet}[.]){{3}}{octet}"
    alternatives = [ipv4] if 4 in versions else []
    if 6 in versions:
        # A dotted tail replaces two hextets. For compressed forms reserve
        # at least one hextet for :: and bound the groups on either side.
        group = "[0-9a-fA-F]{1,4}"
        for count, tail in ((8, ""), (6, ipv4)):
            alternatives.append(f"({group}:){{{count - 1}}}{group}" + (":" + tail if tail else ""))
            for left in range(count):
                prefix = f"({group}:){{{left}}}:" if left else "::"
                remaining = count - left - 1
                if tail:
                    suffix = f"({group}:){{0,{remaining}}}{tail}"
                elif remaining:
                    suffix = f"({group}(:{group}){{0,{remaining - 1}}})?"
                else:
                    suffix = ""
                alternatives.append(prefix + suffix)
    return "^(" + "|".join(alternatives) + ")$"


def _preserve_ip_guards(collection: Any) -> None:
    """Handle universal CIDRs before pySigma expands text prefixes."""
    from sigma.types import SigmaCIDRExpression, SigmaRegularExpression

    for rule in collection.rules:
        pending = list(rule.detection.detections.values())
        while pending:
            item = pending.pop()
            if hasattr(item, "detection_items"):
                pending.extend(item.detection_items)
                continue
            guards = [v for v in item.value if isinstance(v, SigmaCIDRExpression) and v.network.prefixlen == 0]
            if not guards:
                continue
            if len(guards) != len(item.value) or (len(guards) > 1 and item.value_linking != ConditionOR):
                raise ValueError("Use a separate OR selection for address-family /0 CIDRs")
            item.value = [SigmaRegularExpression(_ip_literal_pattern({v.network.version for v in guards}))]


class InsightIDRBackend(TextQueryBackend):
    """Native Rapid7 InsightIDR Log Entry Query Language (LEQL) Backend."""

    name: ClassVar[str] = "Rapid7 InsightIDR LEQL"
    formats: ClassVar[Dict[str, str]] = {
        "default": "where(query)",
        "leql_advanced_search": "Advanced Log Entry Query Language (LEQL) queries",
    }
    requires_pipeline: ClassVar[bool] = False

    group_expression: ClassVar[str] = "({expr})"
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="
    icontains_token: ClassVar[str] = "ICONTAINS"
    istarts_with_token: ClassVar[str] = "ISTARTS-WITH"
    str_double_quote: ClassVar[str] = '"'
    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "*"
    # Explicit Sigma regexes are case-sensitive unless the rule sets |re|i.
    re_flag_prefix = False
    re_expression: ClassVar[str] = "{field}=/{regex}/{flag_i}{flag_m}{flag_s}"
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[List[str]] = ["/"]
    bool_values: ClassVar[Dict[bool, Optional[str]]] = {True: "true", False: "false"}

    def __init__(self, processing_pipeline: Optional[Any] = None):
        if processing_pipeline is None and PYSIGMA_AVAILABLE:
            processing_pipeline = build_insight_idr_pipeline()
        super().__init__(processing_pipeline=processing_pipeline)

    def convert_value_re(self, value: Any, state: ConversionState) -> str:
        from hecate_agent.core.sigma_predicates import slash_pattern

        return _escape_control_chars(slash_pattern(str(value.regexp)))

    def convert_value_str(self, value: Any, state: ConversionState) -> str:
        # LEQL values do not interpret Sigma's wildcard syntax. Use its
        # documented case-insensitive regex predicates to preserve exact,
        # startswith, endswith, and contains semantics, including path escapes.
        # https://docs.rapid7.com/insightidr/components-for-building-a-query/
        pattern = _escape_control_chars(str(value.to_regex(custom_escaped="/").regexp))
        return f"/^{pattern}$/i"

    def convert_condition_field_eq_val_bool(self, cond: Any, state: ConversionState) -> str:
        # Rapid7 InsightIDR network flow logs encode direction as OUTBOUND/INBOUND
        # strings, not boolean true/false.
        if cond.field == "direction":
            val = "OUTBOUND" if cond.value.boolean else "INBOUND"
            return f'direction="{val}"'
        return cast(str, super().convert_condition_field_eq_val_bool(cond, state))

    def finalize_query_default(self, rule: Any, query: str, index: int, state: Any) -> str:
        return f"where({query})"

    def finalize_query_leql_advanced_search(self, rule: Any, query: str, index: int, state: Any) -> str:
        return f"where({query})"


@dataclass
class TranspiledQuery:
    """A transpiled search query for a specific EDR or SIEM platform."""

    target: str
    platform_name: str
    dialect: str
    file_extension: str
    query: Optional[str]
    success: bool = False
    error_message: Optional[str] = None
    validation: Optional[QueryValidationResult] = None
    #: ok, unsupported, unmapped_fields, invalid or error. Decides ``success`` when given.
    status: str = ""
    unmapped_fields: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.status:
            self.success = self.status == "ok"
        else:
            self.status = "ok" if self.success else "error"

    @property
    def verification(self) -> str:
        """``parsed`` when a real parser accepted the query, else ``failed`` or ``unverified``."""
        if not self.success:
            return "failed"
        return self.validation.verification if self.validation else "unverified"


#: A rule must convert for one of these to be kept, and for all of them to be published.
REQUIRED_TARGETS = ("elastic_eql",)


def conversion_summary(results: Dict[str, TranspiledQuery]) -> Dict[str, Dict[str, Any]]:
    """What happened on each target, without the query text."""
    return {
        target: {
            "status": result.status,
            "verification": result.verification,
            "unmapped_fields": list(result.unmapped_fields),
            "error": " ".join((result.error_message or "").split())[:300],
        }
        for target, result in results.items()
    }


def failed_conversions(results: Dict[str, TranspiledQuery], targets: Iterable[str]) -> List[str]:
    """``target (status): reason`` for each of ``targets`` without a usable query."""
    failures = []
    for target in targets:
        result = results.get(target)
        if result is None:
            failures.append(f"{target} (error): not converted")
        elif result.status != "ok" or not (result.query or "").strip():
            reason = " ".join((result.error_message or "no query").split())[:200]
            failures.append(f"{target} ({result.status if result.status != 'ok' else 'error'}): {reason}")
    return failures


def required_conversion_problem(results: Dict[str, TranspiledQuery], required: Iterable[str]) -> Optional[str]:
    """Why a rule cannot be used: none of its required targets has a query."""
    targets = list(required) or list(REQUIRED_TARGETS)
    failures = failed_conversions(results, targets)
    return "converts for no required target: " + "; ".join(failures) if len(failures) == len(targets) else None


_UNKNOWN_FIELD_RE = re.compile(r"Invalid SigmaDetectionItem field name encountered: ([^\s.]+)\.")


def _failure(exc: Exception, rule_yaml: str) -> tuple[str, List[str], str]:
    """``(status, unmapped fields, message)``: a target that cannot express a rule is not a crash.

    The SentinelOne and Kusto pipelines keep errors between conversions, so
    their message also names fields of earlier rules. Only this rule's count.
    """
    if isinstance(exc, UnmappedFields):
        return "unmapped_fields", exc.fields, str(exc)
    named = list(dict.fromkeys(_UNKNOWN_FIELD_RE.findall(str(exc))))
    if named:
        own = [name for name in named if re.search(rf"(?<![\w.\-]){re.escape(name)}(?![\w.\-])", rule_yaml)] or named[:1]
        return "unmapped_fields", own, f"no field mapping for {', '.join(own)}"
    refused = isinstance(exc, (ValueError, NotImplementedError)) or type(exc).__module__.startswith("sigma.")
    return ("unsupported" if refused else "error"), [], str(exc) or type(exc).__name__


class SigmaTranspiler:
    """Multi-target query transpiler for Sigma detection rules."""

    #: Set under the conversion lock, for the conversion in progress.
    _declared: ClassVar[Any] = SimpleNamespace(fields=frozenset())

    TARGET_MDE = "sentinel_kql"
    TARGET_CROWDSTRIKE = "crowdstrike_cql"
    TARGET_RAPID7 = "rapid7_leql"
    TARGET_SENTINELONE = "sentinelone_s1ql"
    TARGET_SPLUNK = "splunk_spl"
    TARGET_ELASTIC = "elastic_eql"

    SUPPORTED_TARGETS = [
        TARGET_MDE,
        TARGET_CROWDSTRIKE,
        TARGET_RAPID7,
        TARGET_SENTINELONE,
        TARGET_SPLUNK,
        TARGET_ELASTIC,
    ]

    TARGET_METADATA = {
        TARGET_MDE: {
            "name": "Microsoft Defender / Microsoft Sentinel",
            "dialect": "kql",
            "extension": ".kql",
        },
        TARGET_CROWDSTRIKE: {
            "name": "CrowdStrike Falcon (LogScale / Raptor)",
            "dialect": "cql",
            "extension": ".cql",
        },
        TARGET_RAPID7: {
            "name": "Rapid7 InsightIDR",
            "dialect": "leql",
            "extension": ".leql",
        },
        TARGET_SENTINELONE: {
            "name": "SentinelOne (S1QL / Deep Visibility)",
            "dialect": "s1ql",
            "extension": ".s1ql",
        },
        TARGET_SPLUNK: {
            "name": "Splunk Enterprise / Cloud (SPL)",
            "dialect": "spl",
            "extension": ".spl",
        },
        TARGET_ELASTIC: {
            "name": "Elastic Security (EQL)",
            "dialect": "eql",
            "extension": ".eql",
        },
    }

    def __init__(self) -> None:
        self.validator = QueryValidator()
        if not PYSIGMA_AVAILABLE:
            logger.warning("pySigma and required backends not installed; transpilation will fail open.")

    @classmethod
    def clear_cache(cls) -> None:
        """Clear converted queries, backend instances and processing pipelines."""
        clear_backend_cache()

    def validate_query(self, target: str, query: str) -> QueryValidationResult:
        """Validate an arbitrary query against the target platform dialect rules."""
        return self.validator.validate(target, query)

    @classmethod
    def normalize_rule_for_backends(cls, rule_yaml: str) -> str:
        """Alias for backward-compatible logsource normalization without target."""
        return cls.normalize_rule_for_backend(rule_yaml, target="")

    @classmethod
    def normalize_rule_for_backend(cls, rule_yaml: str, target: str = "") -> str:
        """Ensure standard logsource and field mappings are aligned with vendor pipelines."""
        try:
            parsed = yaml.safe_load(rule_yaml)
            if not isinstance(parsed, dict):
                return rule_yaml

            logsource = parsed.get("logsource", {})
            if not isinstance(logsource, dict):
                return rule_yaml

            category = str(logsource.get("category") or "").strip().lower()
            product = logsource.get("product")
            service = logsource.get("service")
            changed = False

            # The FDR pipeline recognizes the macOS product only as macos.
            if target == cls.TARGET_CROWDSTRIKE and isinstance(product, str) and product.lower() == "osx":
                logsource["product"] = "macos"
                parsed["logsource"] = logsource
                changed = True

            # Name an OS only when the rule itself shows it. Anything else stays
            # unscoped: a guess hides the hunt's other systems without a word.
            if not product and not service and category not in {"webserver", "proxy"}:
                if implied_os(category, parsed.get("detection")) == "windows":
                    logsource["product"] = "windows"
                    parsed["logsource"] = logsource
                    changed = True

            return yaml.dump(parsed, sort_keys=False) if changed else rule_yaml
        except Exception:
            return rule_yaml

    def transpile(
        self,
        rule_yaml: str,
        targets: Optional[List[str]] = None,
        native_fields: Iterable[str] = (),
    ) -> Dict[str, TranspiledQuery]:
        """Transpile a Sigma rule YAML string to multiple target EDR/SIEM query dialects.

        Args:
            rule_yaml: The canonical Sigma rule in YAML string format.
            targets: List of target identifiers to generate (defaults to all supported).
            native_fields: Fields the deployment declares, for example in an approved telemetry
                inventory. Never take them from a rule, a report or a model.

        Returns:
            Dictionary mapping target ID to TranspiledQuery instance.
        """
        if targets is None:
            targets = list(self.SUPPORTED_TARGETS)

        results: Dict[str, TranspiledQuery] = {}

        if not PYSIGMA_AVAILABLE:
            for target in targets:
                meta = self.TARGET_METADATA.get(target, {"name": target, "dialect": "txt", "extension": ".txt"})
                results[target] = TranspiledQuery(
                    target=target,
                    platform_name=meta["name"],
                    dialect=meta["dialect"],
                    file_extension=meta["extension"],
                    query=None,
                    success=False,
                    error_message="pySigma or backend packages not available in environment",
                )
            return results

        declared = frozenset(native_fields)
        # Declared fields change the answer, so they are part of the cache key.
        rule_digest = hashlib.sha256("\0".join([rule_yaml, *sorted(declared)]).encode("utf-8")).digest()
        for target in targets:
            meta = self.TARGET_METADATA.get(target, {"name": target, "dialect": "txt", "extension": ".txt"})
            try:
                query, val_res = self._validated_conversion(rule_yaml, rule_digest, target, declared)
                if not val_res.is_valid:
                    results[target] = TranspiledQuery(
                        target=target,
                        platform_name=meta["name"],
                        dialect=meta["dialect"],
                        file_extension=meta["extension"],
                        query=query,
                        status="invalid",
                        error_message=f"Syntax validation failed: {'; '.join(val_res.error_messages)}",
                        validation=val_res,
                    )
                else:
                    results[target] = TranspiledQuery(
                        target=target,
                        platform_name=meta["name"],
                        dialect=meta["dialect"],
                        file_extension=meta["extension"],
                        query=query,
                        success=True,
                        validation=val_res,
                    )
            except Exception as exc:
                logger.debug("Transpilation failed for target %s: %s", target, exc)
                status, unmapped, message = _failure(exc, rule_yaml)
                results[target] = TranspiledQuery(
                    target=target,
                    platform_name=meta["name"],
                    dialect=meta["dialect"],
                    file_extension=meta["extension"],
                    query=None,
                    status=status,
                    unmapped_fields=unmapped,
                    error_message=message,
                )

        return results

    def _validated_conversion(
        self, rule_yaml: str, digest: bytes, target: str, declared: frozenset[str]
    ) -> tuple[str, QueryValidationResult]:
        converter = self._transpile_single_target
        normalizer = self.normalize_rule_for_backend
        key = (digest, target, getattr(converter, "__func__", converter), getattr(normalizer, "__func__", normalizer))
        # Custom subclasses may have per-instance conversion settings. Do not
        # share their output across instances without a declared settings key.
        cacheable = type(self) is SigmaTranspiler
        if not cacheable:
            return self._convert_and_validate(rule_yaml, target, key, None, declared)
        with _QUERY_CACHE_LOCK:
            lock = _QUERY_LOCKS.setdefault(key, threading.RLock())
        # A second caller for the same key must see the first caller's
        # validated result before deciding.
        with lock:
            return self._convert_and_validate(rule_yaml, target, key, lock, declared)

    def _convert_and_validate(
        self, rule_yaml: str, target: str, key: tuple[Any, ...], lock: threading.RLock | None, declared: frozenset[str]
    ) -> tuple[str, QueryValidationResult]:
        cacheable = lock is not None
        with _QUERY_CACHE_LOCK:
            query = _QUERY_CACHE.get(key) if cacheable else None
        if query is None:
            normalized = self.normalize_rule_for_backend(rule_yaml, target)
            with _CONVERSION_LOCK:
                self._declared.fields = declared
                query = self._transpile_single_target(normalized, target)
        validation = self.validator.validate(target, query)
        # Derive the warning from the emitted mixed-source guard even on cache hits.
        if target == self.TARGET_SPLUNK and _NON_SYSMON in query:
            validation.issues.append(
                ValidationIssue(
                    severity="warning",
                    code="SPLUNK_EVENT_SCOPE",
                    message="Only recognized Sysmon events are restricted by ID. Verify event types for other sources.",
                )
            )
        if "x_hecate_file_activity" in rule_yaml and target not in {self.TARGET_ELASTIC, self.TARGET_MDE}:
            try:
                docs = [doc for doc in yaml.safe_load_all(rule_yaml) if isinstance(doc, dict)]
            except yaml.YAMLError:
                docs = []
            if any(doc.get("x_hecate_file_activity") == "write" for doc in docs):
                validation.issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="WRITE_SOURCE_REQUIRED",
                        message="Scope this search to file creation and write telemetry at the source.",
                    )
                )
        if cacheable:
            with _QUERY_CACHE_LOCK:
                if _QUERY_LOCKS.get(key) is not lock:
                    return query, validation  # cleared while the conversion ran
                if validation.is_valid and query and len(query.encode("utf-8")) <= MAX_CACHED_QUERY_BYTES:
                    _QUERY_CACHE[key] = query
                    _QUERY_CACHE.move_to_end(key)
                    while len(_QUERY_CACHE) > MAX_QUERY_CACHE_ENTRIES:
                        _QUERY_CACHE.popitem(last=False)
                else:
                    _QUERY_CACHE.pop(key, None)
        return query, validation

    @staticmethod
    def _check_fields(col: Any, target: str, sources: List[tuple[Any, Any]], declared: Iterable[str]) -> None:
        """Every field name the pipeline left on the rules must exist on the target."""
        from hecate_agent.core.sigma_predicates import detection_items

        for rule, (category, product) in zip(col.rules, sources, strict=True):
            require_native_fields(target, category, product, (item.field for item in detection_items(rule)), declared)

    def _transpile_single_target(self, rule_yaml: str, target: str) -> str:
        """Internal helper to convert a Sigma rule for a specific backend."""
        # Always parse a fresh collection to avoid in-place pipeline AST mutation
        from hecate_agent.core.sigma_predicates import (
            basename,
            detection_items,
            map_dns_image,
            needs_spl_where,
            requires_dns_name,
            scope_eql,
            scope_mde_writes,
            scope_spl_dns,
            spl_where,
        )

        col = SigmaCollection.from_yaml(rule_yaml)
        if any(not isinstance(rule, SigmaRule) for rule in col.rules):
            raise ValueError("SigmaCorrelationRule is not supported for single-query transpilation")
        # Pipelines rewrite the log source, so keep the rule's own.
        sources = [(r.logsource.category, r.logsource.product) for r in col.rules]
        # A Linux rule using native ECS event constraints must not silently
        # lose the action or host filter on a non-ECS backend.
        if target != self.TARGET_ELASTIC and any(
            r.logsource.product == "linux"
            and any(item.field in {"event.type", "file.type", "host.id"} for item in detection_items(r))
            for r in col.rules
        ):
            raise ValueError("Native Linux ECS constraints require Elastic EQL")
        activities = {r.custom_attributes.get("x_hecate_file_activity") for r in col.rules}
        write_scope = "write" in activities
        if activities - {None, "write"} or (
            write_scope and (activities != {"write"} or any(r.logsource.category != "file_event" for r in col.rules))
        ):
            raise ValueError("Expected a uniform write scope on file_event rules")
        if len(col.rules) > 1:
            per_rule_queries: List[str] = []
            for rule in col.rules:
                sub_yaml = yaml.safe_dump(rule.to_dict(), sort_keys=False)
                per_rule_queries.append(
                    self._transpile_single_target(self.normalize_rule_for_backend(sub_yaml, target), target)
                )
            return "\n\n".join(per_rule_queries)
        if target in {self.TARGET_SPLUNK, self.TARGET_RAPID7, self.TARGET_SENTINELONE}:
            _preserve_ip_guards(col)

        if target == self.TARGET_MDE:

            class _EscapedKustoBackend(KustoBackend):  # type: ignore[misc, valid-type]
                def convert_value_str(self, s: Any, state: ConversionState) -> str:
                    return _escape_control_chars(cast(str, super().convert_value_str(s, state)))

                def convert_value_re(self, r: Any, state: ConversionState) -> str:
                    return _escape_control_chars(cast(str, super().convert_value_re(r, state)))

                def convert_condition_field_eq_val_str(self, cond: Any, state: Any) -> str:
                    from sigma.types import SigmaCasedString

                    rendered = cast(str, super().convert_condition_field_eq_val_str(cond, state))
                    # KQL `matches regex` is case-sensitive; preserve Sigma's default case folding.
                    if not isinstance(cond.value, SigmaCasedString) and ' matches regex "' in rendered:
                        return re.sub(r' matches regex "(?!\(\?i\))', ' matches regex "(?i)', rendered)
                    return rendered

            path_predicate = False
            for rule in col.rules:
                pending = list(rule.detection.detections.values())
                while pending:
                    item = pending.pop()
                    if hasattr(item, "detection_items"):
                        pending.extend(item.detection_items)
                    elif item.field in {"Image", "ParentImage", "TargetFilename"}:
                        path_predicate = True
                    elif item.field == "Initiated":
                        raise ValueError(
                            "MDE mapping cannot preserve the Initiated direction predicate; "
                            "an explicit direction mapping is required"
                        )
                    elif any(":" in str(getattr(value, "cidr", "")) for value in item.value):
                        raise ValueError("Kusto backend uses IPv4 CIDR functions and cannot preserve IPv6 CIDRs")
            if col.rules and col.rules[0].logsource.category in {"proxy", "webserver", "web", "apache", "nginx", "iis"}:
                raise ValueError(
                    "HTTP KQL requires an explicit deployed table and field mapping; generic Sigma field names must not become quoted string constants"
                )
            if col.rules and col.rules[0].logsource.category == "dns_query":
                # DNS is a Sentinel ASIM signal, not a generic DeviceEvents
                # field. Preserve the condition AST while mapping only fields
                # whose meaning is established by the ASIM DNS schema.
                # https://learn.microsoft.com/azure/sentinel/normalization-schema-dns
                for rule in col.rules:
                    pending = list(rule.detection.detections.values())
                    while pending:
                        item = pending.pop()
                        if hasattr(item, "detection_items"):
                            pending.extend(item.detection_items)
                        elif item.field not in _SENTINEL_ASIM_DNS_MAPPING:
                            raise ValueError(f"Sentinel ASIM DNS mapping does not support field {item.field!r}")
                kusto_backend = _get_or_create_backend(
                    "mde_asim_dns",
                    lambda: _EscapedKustoBackend(
                        processing_pipeline=_freeze_invalid_field_messages(
                            ProcessingPipeline(
                                items=[ProcessingItem(transformation=FieldMappingTransformation(_SENTINEL_ASIM_DNS_MAPPING))]
                            )
                        )
                    ),
                )
                queries = kusto_backend.convert(col)
                if not queries:
                    raise ValueError("No query returned from Sentinel ASIM DNS backend")
                return "\n\n".join(f"_Im_Dns | where {query}" for query in queries)

            # Defender may supply a directory and a separate filename or an
            # already joined path. Compare Unix paths consistently in both tables.
            category = col.rules[0].logsource.category if col.rules else None
            unix_paths = "\n---" not in rule_yaml and implied_os("", yaml.safe_load(rule_yaml).get("detection")) == "unix"
            if (
                path_predicate
                and category in {"file_event", "process_creation"}
                and all(
                    r.logsource.category == category
                    and (r.logsource.product in {"linux", "macos", "osx"} or (unix_paths and not r.logsource.product))
                    for r in col.rules
                )
            ):
                is_file = category == "file_event"
                expected_table = "DeviceFileEvents" if is_file else "DeviceProcessEvents"
                target_path = "HecateTargetPath" if is_file else "HecateProcessPath"
                initiator = "HecateWriterPath" if is_file else "HecateParentPath"

                class _UnixPathBackend(_EscapedKustoBackend):  # type: ignore[misc, valid-type]
                    def escape_and_quote_field(self, field_name: str) -> str:
                        if field_name == "FolderPath":
                            return target_path
                        if field_name == "InitiatingProcessFolderPath":
                            return initiator
                        return cast(str, super().escape_and_quote_field(field_name))

                path_backend = _get_or_create_backend(
                    f"mde_unix_{category}",
                    lambda: _UnixPathBackend(
                        processing_pipeline=_freeze_invalid_field_messages(microsoft_365_defender_pipeline())
                    ),
                )
                queries = path_backend.convert(col)
                if not queries:
                    raise ValueError("No Unix path query returned from Kusto/MDE backend")
                rendered = []
                for query in queries:
                    table, sep, predicate = query.partition("\n")
                    if table.strip() != expected_table or not sep:
                        raise ValueError(f"Expected {expected_table} for {category}")
                    lines = [table]
                    for alias, prefix in ((target_path, ""), (initiator, "InitiatingProcess")):
                        if alias in predicate:
                            folder, name = prefix + "FolderPath", prefix + "FileName"
                            lines.append(
                                f"| extend {alias} = iff(isempty({folder}) or isempty({name}) or "
                                f'{folder} endswith_cs strcat("/", {name}), {folder}, '
                                f'strcat(trim_end("/+", {folder}), "/", {name}))'
                            )
                    if write_scope:
                        predicate = scope_mde_writes(predicate)
                    rendered.append("\n".join([*lines, predicate]))
                return "\n\n".join(rendered)

            for rule in col.rules:
                if rule.logsource.category not in {"process_creation", "file_event"}:
                    continue
                target_field = "TargetFilename" if rule.logsource.category == "file_event" else "Image"
                windows_only = rule.logsource.product == "windows"
                for item in detection_items(rule):
                    if item.field == target_field and item.value:
                        names: list[Any] = []
                        for val in item.value:
                            base_name: Any = basename(val)
                            if (
                                base_name is not None
                                and windows_only
                                and not (isinstance(val.s[1], str) and val.s[1].startswith("\\"))
                            ):
                                base_name = None
                            names.append(base_name)
                        if all(name is not None for name in names):
                            item.field = "FileName"
                            item.value = names

            query_table: Optional[str] = None
            try:
                first_rule = col.rules[0] if col.rules else None
                logsource = getattr(first_rule, "logsource", None)
                category = getattr(logsource, "category", None)
                if category:
                    cat = str(category).lower()
                    if cat == "firewall":
                        query_table = "CommonSecurityLog"
                    elif cat in {"cloud", "azure", "office365", "o365"}:
                        query_table = "CloudAppEvents"
            except Exception:
                pass

            mde_key = f"mde_table_{query_table}" if query_table else "mde_default"
            kusto_backend = _get_or_create_backend(
                mde_key,
                lambda: _EscapedKustoBackend(
                    processing_pipeline=_freeze_invalid_field_messages(
                        microsoft_365_defender_pipeline(query_table=query_table)
                        if query_table
                        else microsoft_365_defender_pipeline()
                    )
                ),
            )
            try:
                queries = kusto_backend.convert(col)
            except Exception as k_err:
                if "Unable to determine table name" in str(k_err):
                    fallback_backend: Any = _get_or_create_backend(
                        "mde_table_DeviceEvents",
                        lambda: _EscapedKustoBackend(
                            processing_pipeline=_freeze_invalid_field_messages(
                                microsoft_365_defender_pipeline(query_table="DeviceEvents")
                            )
                        ),
                    )
                    queries = fallback_backend.convert(col)
                else:
                    raise
            if not queries:
                raise ValueError("No query returned from Kusto/MDE backend")
            if write_scope:
                queries = [scope_mde_writes(q) for q in queries]
            return "\n\n".join(queries)

        if target == self.TARGET_CROWDSTRIKE:
            for rule in col.rules:
                if rule.logsource.category == "dns_query" and not rule.logsource.product:
                    map_dns_image(rule)
            if col.rules:
                r0 = col.rules[0]
                if r0.logsource.category in {"process_creation", "image_load"}:
                    pending = list(r0.detection.detections.values())
                    while pending:
                        item = pending.pop()
                        if hasattr(item, "detection_items"):
                            pending.extend(item.detection_items)
                        elif item.field in {"Hashes", "Hash"}:
                            raise ValueError(
                                "CrowdStrike FDR does not have a combined Hashes field; "
                                "map SHA256/MD5 to SHA256HashData/MD5HashData explicitly"
                            )
                if any(r.logsource.category == "process_creation" and not r.logsource.product for r in col.rules):
                    raise ValueError("CrowdStrike process fields differ by operating system, and the rule names none")
                if r0.logsource.category == "network_connection":
                    pending = list(r0.detection.detections.values())
                    while pending:
                        item = pending.pop()
                        if hasattr(item, "detection_items"):
                            pending.extend(item.detection_items)
                        elif item.field == "Initiated":
                            raise ValueError(
                                "CrowdStrike FDR pipeline cannot preserve the Initiated predicate; "
                                "map to #event_simpleName=NetworkConnectIP4 or NetworkReceiveAcceptIP4 explicitly"
                            )

            neutral_dns = bool(
                col.rules and all(r.logsource.category == "dns_query" and not r.logsource.product for r in col.rules)
            )

            def _create_cs_backend() -> Any:
                # CQL evaluates OR before implicit AND. Group both mixed
                # directions explicitly so the Sigma tree survives rendering.
                class _CrowdStrikePrecedenceBackend(LogScaleBackend):  # type: ignore[misc, valid-type]
                    precedence = (ConditionNOT, ConditionAND, ConditionOR)

                    def compare_precedence(self, outer: Any, inner: Any) -> bool:
                        if isinstance(outer, ConditionOR) and isinstance(inner, ConditionAND):
                            return False
                        return cast(bool, super().compare_precedence(outer, inner))

                    def convert_condition_field_eq_val_str(self, cond: Any, state: Any) -> str:
                        from sigma.types import SpecialChars

                        # FDR maps ParentImage to a basename. A Unix suffix
                        # */name is exact there and */name* becomes a prefix.
                        if cond.field == "ParentBaseFileName" and "/" in str(cond.value):
                            from dataclasses import replace

                            if not str(cond.value).startswith("*/") or "/" in str(cond.value)[2:]:
                                raise ValueError("ParentBaseFileName cannot preserve a parent directory constraint")
                            basename = cond.value[2:]
                            if not str(basename) or str(basename).startswith("*"):
                                raise ValueError("Expected a parent executable basename")
                            cond = replace(cond, value=basename)
                        # Pure wildcard values like contains: "*" otherwise render as
                        # field=//i, which CQL parses as a '//' line comment.
                        if cond.value.s and all(part == SpecialChars.WILDCARD_MULTI for part in cond.value.s):
                            return f"{self.escape_and_quote_field(cond.field)}=*"
                        return cast(str, super().convert_condition_field_eq_val_str(cond, state))

                    def convert_value_str(self, s: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_str(s, state)))

                    def convert_value_str_re(self, s: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_str_re(s, state)))

                    # Preserve backslash-escaped quotes/slashes and escape only unescaped '/'.
                    def convert_value_re(self, value: Any, state: Any) -> str:
                        return _escape_cql_regex(str(value.regexp))

                    def finalize_query_default(self, rule: Any, query: str, index: int, state: Any) -> str:
                        rendered = cast(str, getattr(super(), "finalize_query_default")(rule, query, index, state))
                        return re.sub(r"(?<![#\w])event_simpleName=", "#event_simpleName=", rendered)

                if neutral_dns:
                    # Already reduced to proven basenames. The FDR Windows
                    # pipeline assumes every input here is still a full path.
                    return _CrowdStrikePrecedenceBackend(
                        processing_pipeline=ProcessingPipeline(
                            items=[
                                ProcessingItem(transformation=FieldMappingTransformation({"QueryName": "DomainName"})),
                                ProcessingItem(transformation=AddConditionTransformation({"#event_simpleName": "DnsRequest"})),
                            ]
                        )
                    )
                return _CrowdStrikePrecedenceBackend(processing_pipeline=build_crowdstrike_pipeline())

            cs_backend: Any = _get_or_create_backend(
                "crowdstrike_dns_basename" if neutral_dns else "crowdstrike_cql",
                _create_cs_backend,
            )
            queries = cs_backend.convert(col)
            if not queries:
                raise ValueError("No query returned from CrowdStrike backend")
            self._check_fields(col, target, sources, self._declared.fields)
            return "\n\n".join(queries)

        if target == self.TARGET_RAPID7:
            from sigma.types import SigmaBool, SigmaString

            def _rapid7_direction(value: Any) -> Any:
                if isinstance(value, SigmaBool):
                    return SigmaString("OUTBOUND" if value.boolean else "INBOUND")
                if isinstance(value, SigmaString):
                    low = str(value).strip().lower()
                    if low == "true":
                        return SigmaString("OUTBOUND")
                    if low == "false":
                        return SigmaString("INBOUND")
                return value

            for item in (i for rule in col.rules for i in detection_items(rule) if i.field == "Initiated"):
                # Rapid7's `direction` holds a word where Sigma may carry a bool or quoted bool.
                item.value = [_rapid7_direction(v) for v in item.value]
            idr_backend: Any = _get_or_create_backend(
                "rapid7_leql",
                lambda: InsightIDRBackend(),
            )
            queries = idr_backend.convert(col)
            if not queries:
                raise ValueError("No query returned from Rapid7 InsightIDR backend")
            self._check_fields(col, target, sources, self._declared.fields)
            return "\n\n".join(queries)

        if target == self.TARGET_SENTINELONE:

            def _create_s1_backend() -> Any:
                # pySigma's SentinelOneBackend sets escape_char='\\' without
                # escaping literal backslashes in quoted strings, so Windows
                # paths ending in '\\' (e.g. \AppData\Roaming\) escape the
                # closing quote and produce invalid S1QL.
                class _EscapedSentinelOneBackend(SentinelOneBackend):  # type: ignore[misc, valid-type]
                    add_escaped = "\\"
                    re_escape = ('"',)
                    re_flag_prefix = True
                    # pySigma 0.1.3 sets field_null_expression to 'IS NOT EMPTY' (inverted).
                    field_null_expression = "{field} IS EMPTY"

                    def convert_value_str(self, s: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_str(s, state)))

                    def convert_value_re(self, r: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_re(r, state)))

                    def convert_condition_field_eq_val_str(self, cond: Any, state: Any) -> str:
                        import json

                        from sigma.types import SigmaCasedString

                        field_expr = self.escape_and_quote_field(cond.field)
                        if (
                            cond.field in {"SrcProcImagePath", "TgtProcImagePath", "TgtFilePath"}
                            and not cond.value.contains_special()
                        ):
                            exact = "(?i)^" + str(cond.value.to_regex().regexp) + "$"
                            encoded = _escape_control_chars(json.dumps(exact, ensure_ascii=False))
                            return f"{field_expr} RegExp {encoded}"
                        rendered = cast(str, super().convert_condition_field_eq_val_str(cond, state))
                        # pySigma falls back to exact `=` for interior wildcards (e.g. `*a *b*`);
                        # emit RegExp so wildcard and case-folding semantics survive.
                        if cond.value.contains_special() and f'{field_expr} = "' in rendered:
                            prefix = "" if isinstance(cond.value, SigmaCasedString) else "(?i)"
                            pattern = f"{prefix}^" + str(cond.value.to_regex().regexp) + "$"
                            encoded = _escape_control_chars(json.dumps(pattern, ensure_ascii=False))
                            return f"{field_expr} RegExp {encoded}"
                        return rendered

                    def decide_convert_condition_as_in_expression(self, cond: Any, state: Any) -> bool:
                        # The backend renders lists as substring searches.
                        if cond.args and getattr(cond.args[0], "field", "") in {
                            "DstIP",
                            "SrcIP",
                            "DstPort",
                            "SrcPort",
                            "TgtProcPID",
                            "SrcProcPID",
                            "TgtProcImagePath",
                            "SrcProcImagePath",
                            "TgtFilePath",
                        }:
                            return False
                        return cast(bool, super().decide_convert_condition_as_in_expression(cond, state))

                b = _EscapedSentinelOneBackend()
                pipe = build_sentinelone_pipeline()
                if pipe is not None:
                    b.backend_processing_pipeline = pipe
                return b

            s1_backend: Any = _get_or_create_backend(
                "sentinelone_s1ql",
                _create_s1_backend,
            )
            queries = s1_backend.convert(col)
            if not queries:
                raise ValueError("No query returned from SentinelOne backend")
            return "\n\n".join(queries)

        if target == self.TARGET_SPLUNK:

            def _create_splunk_backend() -> Any:
                # Group mixed Boolean operations explicitly in SPL base searches.
                class _SplunkPrecedenceBackend(SplunkBackend):  # type: ignore[misc, valid-type]
                    precedence = (ConditionNOT, ConditionAND, ConditionOR)

                    def compare_precedence(self, outer: Any, inner: Any) -> bool:
                        if isinstance(outer, ConditionOR) and isinstance(inner, ConditionAND):
                            return False
                        return cast(bool, super().compare_precedence(outer, inner))

                    def convert_condition(self, cond: Any, state: Any) -> Any:
                        if needs_spl_where(cond):
                            return "*\n| where " + spl_where(cond)
                        return super().convert_condition(cond, state)

                    def convert_value_str(self, s: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_str(s, state)))

                    def convert_value_re(self, r: Any, state: ConversionState) -> str:
                        return _escape_control_chars(cast(str, super().convert_value_re(r, state)))

                    # pySigma's default emits literal DestinationIp="10.0.0.0/8",
                    # which never CIDR-matches in Splunk base search. Setting None
                    # expands CIDRs into valid wildcard prefix matches.
                    cidr_expression = None

                return _SplunkPrecedenceBackend(processing_pipeline=splunk_windows_pipeline())

            sp_backend: Any = _get_or_create_backend(
                "splunk_spl",
                _create_splunk_backend,
            )
            image_dns = bool(
                col.rules
                and all(
                    r.logsource.category == "dns_query" and any(i.field == "Image" for i in detection_items(r))
                    for r in col.rules
                )
            )
            source = col.rules[0].logsource if col.rules else None
            code = _SYSMON_EVENT_IDS.get((source.category or "").lower()) if source else None
            sysmon_only = bool(source and (source.service or "").lower() == "sysmon")
            queries = sp_backend.convert(col)
            if code is not None:
                queries = [_scope_splunk_event(q, code, sysmon_only) for q in queries]
            if image_dns:
                queries = [scope_spl_dns(q) for q in queries]
            if not queries:
                raise ValueError("No query returned from Splunk backend")
            self._check_fields(col, target, sources, self._declared.fields)
            return "\n\n".join(queries)

        if target == self.TARGET_ELASTIC:
            from sigma.types import (
                SigmaCasedString,
                SigmaNull,
                SigmaNumber,
                SigmaRegularExpressionFlag,
                SigmaString,
            )

            from hecate_agent.core.elastic_sigma_pipeline import (
                audit_datasets,
                audit_pipeline,
                registry_details,
                TASK_COMMAND,
                windows_event_schema,
                windows_event_pipeline,
                windows_pipeline,
            )

            source = col.rules[0].logsource if col.rules else None
            source_category = (source.category or "").lower() if source else ""
            datasets = audit_datasets(source.category, source.product, source.service) if source else ()
            _eql_category_map = {
                "process_creation": "process",
                "file_event": "file",
                "file_change": "file",
                "file_rename": "file",
                "file_delete": "file",
                "network_connection": "network",
                "firewall": "network",
                "webserver": "web",
                "dns_query": "network",
                "dns": "network",
                "registry_event": "registry",
                "registry_add": "registry",
                "registry_set": "registry",
                "registry_delete": "registry",
            }

            class _ElasticTypedEqlBackend(EqlBackend):  # type: ignore[misc, valid-type]
                """Preserve ECS field types, operator precedence, and event categories."""

                precedence = (ConditionNOT, ConditionAND, ConditionOR)

                def finalize_query_default(self, rule: Any, query: str, index: int, state: Any) -> str:
                    base_fn = getattr(super(), "finalize_query_default")
                    rendered = cast(str, base_fn(rule, query, index, state))
                    if rendered.startswith("any where "):
                        cat = str(getattr(getattr(rule, "logsource", None), "category", "") or "").lower()
                        ecs_cat = _eql_category_map.get(cat)
                        if ecs_cat:
                            return f"{ecs_cat} where {rendered[len('any where ') :]}"
                    return rendered

                # EQL encodes case folding in the operator. Do not insert
                # inline PCRE flags into Lucene patterns.
                re_flag_prefix = False
                re_flags = {SigmaRegularExpressionFlag.IGNORECASE: "~"}
                re_expression = '{field} regex{flag_i} "{regex}"'
                # Escape newlines/tabs/controls explicitly in convert_value_str instead of
                # letting pySigma emit backslash + raw newline.
                add_escaped = '\\"'
                re_escape = ('"',)

                def convert_value_str(self, s: Any, state: ConversionState) -> str:
                    return _escape_control_chars(cast(str, super().convert_value_str(s, state)))

                def convert_value_re(self, value: Any, state: Any) -> str:
                    # Lucene matches the entire field, whereas Sigma regexes
                    # match substrings unless anchored. Rewrite anchors and
                    # translate Lucene-incompatible constructs on the raw regex
                    # before single-pass EQL+Lucene string escaping.
                    raw = _translate_lucene_regex(_sigma_re_to_fullmatch(str(value.regexp)))
                    return _escape_eql_regex(raw)

                def convert_condition_field_eq_val_str_case_sensitive(self, cond: Any, state: Any) -> str:
                    if isinstance(cond.value, SigmaString) and cond.value.contains_special():
                        return f"{self.escape_and_quote_field(cond.field)} like {self.convert_value_str(cond.value, state)}"
                    return cast(str, super().convert_condition_field_eq_val_str_case_sensitive(cond, state))

                def convert_condition_field_eq_val_num(self, cond: Any, state: Any) -> str:
                    return f"{self.escape_and_quote_field(cond.field)}=={cond.value}"

                def convert_condition_field_eq_val_bool(self, cond: Any, state: Any) -> str:
                    if cond.field == "network.direction":
                        direction = "egress" if cond.value.boolean else "ingress"
                        return f'{self.escape_and_quote_field(cond.field)}=="{direction}"'
                    value = "true" if cond.value.boolean else "false"
                    return f"{self.escape_and_quote_field(cond.field)}=={value}"

                def convert_condition_field_eq_val_str(self, cond: Any, state: Any) -> str:
                    # Sigma rules often write Initiated as text. "true" is not a direction in Elastic.
                    direction = {"true": "egress", "false": "ingress"}.get(str(cond.value).lower())
                    if cond.field == "network.direction" and direction:
                        return f'{self.escape_and_quote_field(cond.field)}=="{direction}"'
                    if cond.field in {"source.ip", "destination.ip"}:
                        try:
                            address = ipaddress.ip_address(cond.value.convert())
                        except ValueError as exc:
                            raise ValueError("Elastic IP matching requires an exact IP or CIDR") from exc
                        return f'cidrMatch({self.escape_and_quote_field(cond.field)}, "{address}/{address.max_prefixlen}")'
                    return cast(str, super().convert_condition_field_eq_val_str(cond, state))

                def decide_convert_condition_as_in_expression(self, cond: Any, state: Any) -> bool:
                    # EQL's `like~` does not accept IP/numeric fields and is case-insensitive.
                    if cond.args and (
                        getattr(cond.args[0], "field", "")
                        in {
                            "network.direction",
                            "source.ip",
                            "destination.ip",
                            "source.port",
                            "destination.port",
                            "process.pid",
                            "process.parent.pid",
                            "http.response.status_code",
                        }
                        or any(isinstance(getattr(arg, "value", None), SigmaCasedString) for arg in cond.args)
                    ):
                        return False
                    if any(isinstance(getattr(arg, "value", None), SigmaNumber) for arg in cond.args):
                        return False  # `like~` takes strings only, whatever the field
                    return cast(bool, super().decide_convert_condition_as_in_expression(cond, state))

            if source and source.product == "windows" and str(source.category).startswith("registry_"):
                registry_details(col)
            schemas = {windows_event_schema(rule) for rule in col.rules}
            if len(schemas) > 1:
                raise ValueError("Split Windows rules with different EventID mappings before Elastic conversion")
            winlog = next(iter(schemas), None)
            if winlog:
                es_backend: Any = _get_or_create_backend(
                    f"elastic_windows_event:{winlog}",
                    lambda: _ElasticTypedEqlBackend(processing_pipeline=windows_event_pipeline(winlog)),
                )
            elif col.rules and source_category in {"proxy", "webserver"}:
                # Proxy/webserver fields do not pass through ecs_windows(). Preserve
                # their meaning with an explicit ECS mapping instead of
                # emitting raw fields such as c-useragent into EQL.
                for rule in col.rules:
                    pending = list(rule.detection.detections.values())
                    while pending:
                        item = pending.pop()
                        if hasattr(item, "detection_items"):
                            pending.extend(item.detection_items)
                        elif item.field not in _ELASTIC_PROXY_MAPPING:
                            raise UnmappedFields(
                                [item.field],
                                f"{source_category.title()} ECS mapping does not support field {item.field!r}",
                            )
                es_backend = _get_or_create_backend(
                    "elastic_proxy_webserver",
                    lambda: _ElasticTypedEqlBackend(
                        processing_pipeline=ProcessingPipeline(
                            items=[ProcessingItem(transformation=FieldMappingTransformation(_ELASTIC_PROXY_MAPPING))]
                        )
                    ),
                )
            elif col.rules and (
                col.rules[0].logsource.product in {"linux", "macos", "osx"}
                # ECS names no value for the BSDs' host.os.type, so those stay unscoped.
                or (
                    col.rules[0].logsource.product in {"freebsd", "openbsd", "netbsd", "bsd", "unix"}
                    and col.rules[0].logsource.category in ENDPOINT_CATEGORIES
                )
                or (
                    not col.rules[0].logsource.product
                    and (
                        source_category in {"process_creation", "image_load"}
                        or (
                            not col.rules[0].logsource.service
                            and source_category in {"file_event", "registry_event", "network_connection", "dns_query"}
                        )
                    )
                )
            ):
                # ecs_windows() leaves non-Windows Sigma fields unchanged and turns
                # OS-neutral Hashes into winlog.event_data.Hashes. Use ECS fields
                # explicitly and reject signals without a mapping.
                # https://www.elastic.co/docs/reference/ecs/ecs-process
                category = source_category
                supports_hashes = category in {"process_creation", "image_load"}
                for rule in col.rules:
                    pending = list(rule.detection.detections.values())
                    while pending:
                        item = pending.pop()
                        if hasattr(item, "detection_items"):
                            pending.extend(item.detection_items)
                        elif rule.logsource.product == "linux" and item.field in {"event.type", "file.type", "host.id"}:
                            continue
                        elif item.field not in _ELASTIC_LINUX_MAPPING and not (
                            supports_hashes and item.field in {"Hashes", "Hash"}
                        ):
                            raise UnmappedFields([item.field], f"Linux ECS mapping does not support field {item.field!r}")
                es_backend = _get_or_create_backend(
                    "elastic_linux",
                    lambda: _ElasticTypedEqlBackend(
                        processing_pipeline=ProcessingPipeline(
                            items=[
                                *_elastic_hash_items(),
                                *[
                                    ProcessingItem(
                                        rule_conditions=[LogsourceCondition(product=product)],
                                        transformation=AddConditionTransformation({"host.os.type": os_type}),
                                    )
                                    for product, os_type in (("linux", "linux"), ("macos", "macos"), ("osx", "macos"))
                                ],
                                ProcessingItem(transformation=FieldMappingTransformation(_ELASTIC_LINUX_MAPPING)),
                            ]
                        )
                    ),
                )
            elif source_category == "container_runtime":
                es_backend = _get_or_create_backend(
                    "elastic_container",
                    lambda: _ElasticTypedEqlBackend(
                        processing_pipeline=ProcessingPipeline(
                            items=[ProcessingItem(transformation=FieldMappingTransformation(_ELASTIC_CONTAINER_MAPPING))]
                        )
                    ),
                )
            elif datasets and source and source_category:
                es_backend = _get_or_create_backend(
                    f"elastic_audit:{source_category}:{','.join(datasets)}",
                    lambda: _ElasticTypedEqlBackend(processing_pipeline=audit_pipeline(source_category, datasets)),
                )
            else:
                is_windows = bool(source and source.product == "windows")
                pipeline = windows_pipeline if is_windows else ecs_windows
                es_backend = _get_or_create_backend(
                    "elastic_windows" if is_windows else "elastic_default",
                    lambda: _ElasticTypedEqlBackend(processing_pipeline=pipeline()),
                )
            # Check the Sigma tree before the backend maps the field names.
            # Keep already scoped queries byte-stable for pinned customer packs.
            has_null_dns_query = any(
                item.field == "QueryName" and any(isinstance(v, SigmaNull) for v in item.value)
                for rule in col.rules
                for item in detection_items(rule)
            )
            add_dns_guard = (
                source_category == "dns_query"
                and not has_null_dns_query
                and not all(
                    requires_dns_name(condition.parsed) for rule in col.rules for condition in rule.detection.parsed_condition
                )
            )
            queries = es_backend.convert(col)
            if source and (add_dns_guard or source_category == "file_event"):
                guard = (
                    'event.type in ("creation", "change")' if source_category == "file_event" else "dns.question.name != null"
                )
                scoped = []
                for q in queries:
                    per_guard = (
                        f'{guard} and host.os.type:"windows"'
                        if source.product == "windows" and not _has_windows_os_predicate(q)
                        else guard
                    )
                    scoped.append(scope_eql(q, per_guard))
                queries = scoped
            elif winlog or (source and source.product == "windows"):
                guard = (
                    'event.type=="start" and host.os.type:"windows"'
                    if source and source.product == "windows" and source_category == "process_creation"
                    else 'host.os.type:"windows"'
                )
                queries = [scope_eql(q, guard) for q in queries]
            if not queries:
                raise ValueError("No query returned from Elastic EQL backend")
            declared = self._declared.fields
            if winlog == "windows_task_change":
                # Integration-specific field, available only for the verified task schema.
                declared = declared | {TASK_COMMAND}
            self._check_fields(col, target, sources, declared)
            return "\n\n".join(queries)

        raise ValueError(f"Unsupported transpilation target: {target}")

    def format_markdown_queries(
        self,
        results: Dict[str, TranspiledQuery],
        include_heading: bool = True,
    ) -> str:
        """Format transpiled queries into readable GitHub markdown code blocks."""
        lines = []
        if include_heading:
            lines.append("##### Native EDR & SIEM Queries")
            lines.append("")

        for target in self.SUPPORTED_TARGETS:
            res = results.get(target)
            if not res:
                continue

            lines.append(f"**{res.platform_name} ({res.dialect.upper()}):**")
            if res.success and res.query:
                code_lang = "kql" if res.dialect == "kql" else ("text" if res.dialect == "leql" else res.dialect)
                lines.append(f"```{code_lang}")
                lines.append(res.query.strip())
                lines.append("```")
            else:
                lines.append(f"> *Query conversion unavailable: {res.error_message or 'unsupported log source'}*")
            lines.append("")

        return "\n".join(lines).strip()
