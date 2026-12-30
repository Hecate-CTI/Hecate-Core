"""Compose review candidates from verified source spans and a telemetry vocabulary.

The vocabulary describes individual field values. It contains neither queries
nor rules. A report may supply a literal value, never a field name or operator.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from hecate_agent.core.behavior_extraction import TELEMETRY
from hecate_agent.core.sigma_transpiler import SigmaTranspiler

_FIELD = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+")
_VALUE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_ .:/-]{0,119}")
_LITERAL = {
    "file_path": r"(?:/[A-Za-z0-9_.-]+)+|[A-Za-z]:\\(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]+",
    "file_name": r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+",
    "parent_name": r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.exe",
    "child_name": r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.exe",
    "domain": r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}",
}
_NON_DOMAIN_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "drv",
        "msi",
        "msp",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "hta",
        "scr",
        "pif",
        "cpl",
        "ocx",
        "lnk",
        "jar",
        "pyc",
        "bash",
        "elf",
        "dylib",
        "apk",
        "dex",
        "aab",
        "ipa",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "rar",
        "7z",
        "tar",
        "gz",
        "tgz",
        "bz2",
        "xz",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "vmdk",
        "vmx",
        "doc",
        "docx",
        "docm",
        "xls",
        "xlsx",
        "xlsm",
        "ppt",
        "pptx",
        "pdf",
        "rtf",
        "txt",
        "csv",
        "log",
        "json",
        "xml",
        "yaml",
        "yml",
        "ini",
        "cfg",
        "conf",
        "reg",
        "db",
        "sqlite",
        "bak",
        "tmp",
        "dat",
        "bin",
        "hex",
        "enc",
        "dmp",
        "pdb",
        "pem",
        "crt",
        "cer",
        "pfx",
        "p12",
        "key",
        "pub",
        "pcap",
        "pcapng",
        "evtx",
        "eml",
        "msg",
    }
)
_NON_OS_WINDOWS_RE = re.compile(
    r"\b(?:maintenance|time|service|change|outage|deployment|patching|patch|backup|update|sliding|browser"
    r"|pop[- ]?up|dialog|modal|chat|glass|retention|lookback|execution|scheduling|scheduled|quiet|business"
    r"|rollout|downtime|recovery|grace|observation|capture|collection|monitoring|tuning|context|receive"
    r"|send|congestion|tcp)\s+windows\b",
    re.I,
)
_SUPPORTED_OS_RE = re.compile(r"\b(?:windows|linux|macos|mac os|osx)\b", re.I)
_UNSUPPORTED_OS_RE = re.compile(
    r"\b(?:android|ios|iphone|ipad|esxi|vmware|freebsd|openbsd|netbsd|solaris|aix|hp-ux|chromeos|chromebook|harmonyos)\b",
    re.I,
)
_CLAUSE_STOP_RE = re.compile(
    r"^(?:enabling|allowing|providing|causing|resulting|leading|ensuring|reducing|improving|supporting"
    r"|helping|preventing|avoiding|making|leaving|indicating|showing|revealing|demonstrating|confirming"
    r"|suggesting|using|following|including|meaning|requiring|which|who|whom|whose|where|when|while"
    r"|whereas|although|though|because|since|if|after|before|until|unless|so|as)\b",
    re.I,
)


class Stream(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dataset: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,89}$")
    families: list[str] = Field(min_length=1)
    fields: dict[str, str]
    scope: Literal["host.id", "organization.id"]
    principal: str | None = None
    operation_field: str
    operations: dict[str, list[str]] = Field(min_length=1)
    dimensions: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    literals: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_mapping(self) -> Stream:
        keys = [self.scope, self.operation_field, "event.dataset", *self.dimensions, *self.literals.values()]
        if self.principal is not None:
            keys.append(self.principal)
        if not set(self.families) <= TELEMETRY.keys() or not set(self.literals) <= _LITERAL.keys():
            raise ValueError("Unsupported family or literal role")
        if len(keys) != len(set(keys)) or not (self.literals or self.dimensions):
            raise ValueError("Use distinct fields and at least one target dimension")
        if any(not _FIELD.fullmatch(k) or len(k) > 120 for k in (*keys, *self.fields) if k != "@timestamp"):
            raise ValueError("Expected dotted field names")
        if "@timestamp" in keys or ("host.os.type" in keys and self.scope == "host.id"):
            raise ValueError("Reserved time or platform field")
        for vocab in [self.operations, *self.dimensions.values()]:
            if not vocab:
                raise ValueError("Missing value vocabulary")
            aliases = set()
            for value, names in vocab.items():
                if not _VALUE.fullmatch(value) or value.strip() != value or not names:
                    raise ValueError("Missing or invalid telemetry value")
                for name in names:
                    if not _VALUE.fullmatch(name) or name.strip() != name or name.lower() in aliases:
                        raise ValueError("Invalid or duplicate alias")
                    aliases.add(name.lower())
        return self


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["hecate.telemetry.v1"]
    environment: Literal["synthetic", "declared"]
    streams: list[Stream] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def unique(self) -> Inventory:
        if len({s.dataset for s in self.streams}) != len(self.streams):
            raise ValueError("Dataset names must be unique")
        return self


@dataclass(frozen=True)
class Observation:
    source: str
    event: dict[str, Any]

    @property
    def reference(self) -> dict[str, Any]:
        keys = ("passage_id", "start", "end", "action_start", "object_start")
        return {"source": self.source, **{k: self.event[k] for k in keys}}


@dataclass(frozen=True)
class Selection:
    observation: Observation
    stream: Stream
    terms: dict[str, str]


def _matches(text: str, vocabulary: dict[str, list[str]]) -> list[str]:
    return [
        value
        for value, aliases in vocabulary.items()
        if any(re.search(r"(?<!\w)" + re.escape(a) + r"(?!\w)", text, re.I) for a in aliases)
    ]


def _literal(role: str, event: dict[str, Any]) -> str | None:
    raw = event["subject"] if role == "parent_name" else event["object"]
    if not raw:
        return None
    # Reject partial path matches, including wildcards and multiple targets.
    raw = re.sub(r"^(?:the |a |an )?", "", raw.strip(), flags=re.I)
    if not re.fullmatch(_LITERAL[role], raw, re.I | re.ASCII) or len(raw) > 240:
        return None
    if role == "domain" and raw.rsplit(".", 1)[-1].lower() in _NON_DOMAIN_EXTENSIONS:
        return None
    if any(part in {".", ".."} for part in re.split(r"[/\\]", raw)):
        return None
    return raw


def _missing(stream: Stream, fields: set[str]) -> list[str]:
    return sorted(
        k
        for k in fields
        if stream.fields.get(k)
        not in ({"date", "date_nanos"} if k == "@timestamp" else {"keyword", "constant_keyword", "wildcard"})
    )


def _select(obs: Observation, inventory: Inventory) -> tuple[Selection | None, list[dict[str, Any]]]:
    e = obs.event
    if e["claim"] != "reported_activity":
        return None, [{"reason": "purpose_is_not_completion"}]
    if e["action"].lower() in {"used", "uses", "use", "had", "has", "is", "was", "were"}:
        return None, [{"reason": "non_specific_action"}]
    start = e["action_start"] - e["start"] + len(e["action"])
    end = e["object_start"] - e["start"]
    obj_end = end + len(e["object"])
    clause_left = (
        max(
            e["evidence"].rfind(",", 0, e["action_start"] - e["start"]),
            e["evidence"].rfind(";", 0, e["action_start"] - e["start"]),
        )
        + 1
    )
    next_comma = e["evidence"].find(",", obj_end)
    next_semi = e["evidence"].find(";", obj_end)
    clause_bounds = [pos for pos in (next_comma, next_semi) if pos != -1]
    clause_right = min(clause_bounds) if clause_bounds else len(e["evidence"])
    clause = e["evidence"][clause_left:clause_right]
    trailing_disjunct = False
    tail_pos = obj_end
    while tail_pos < len(e["evidence"]):
        seg_match = re.match(r"^\s*[,;]\s*([^,;.!?]+)", e["evidence"][tail_pos:])
        if not seg_match:
            break
        seg = seg_match.group(1)
        if re.match(r"^or\b", seg, re.I):
            trailing_disjunct = True
            break
        if _CLAUSE_STOP_RE.match(seg):
            break
        if re.search(r"\bor\b", seg, re.I):
            trailing_disjunct = True
            break
        tail_pos += seg_match.end()
    if (
        e["evidence"][start:end].strip()
        or re.search(r"\b(?:either|unless|except)\b", e["evidence"], re.I)
        or re.search(r"\bor\b", clause, re.I)
        or trailing_disjunct
    ):
        return None, [{"reason": "ambiguous_action_target"}]
    candidates = []
    failures: list[dict[str, Any]] = []
    for s in inventory.streams:
        if e["family"] not in s.families:
            continue
        values = [
            value for value, names in s.operations.items() if any(e["action"].casefold() == name.casefold() for name in names)
        ]
        if len(values) != 1:
            failures.append({"dataset": s.dataset, "reason": "unsupported_operation"})
            continue
        terms = {"event.dataset": s.dataset, s.operation_field: values[0]}
        missing = []
        ambiguous = []
        for field, vocab in s.dimensions.items():
            # Match the object of THIS action, never the rest of the report.
            found = _matches(e["object"], vocab)
            if len(found) == 1:
                terms[field] = found[0]
            elif not found:
                missing.append(field)
            else:
                ambiguous.append(field)
        for role, field in s.literals.items():
            literal = _literal(role, e)
            if literal and role == "parent_name":
                prefix = e["evidence"][: e["action_start"] - e["start"]].rstrip()
                if not re.search(r"(?:^|[\s/\\])" + re.escape(literal) + r"$", prefix):
                    literal = None
            if literal and role != "parent_name":
                tail = e["evidence"][end + len(e["object"]) :]
                if tail and not re.match(r"^(?:[.!?]?$|,?\s+(?:then|and|within|on|at|in|from|using|via)\b)", tail, re.I):
                    literal = None
            if literal:
                terms[field] = literal
            else:
                missing.append(field)
        if ambiguous or missing or not (set(terms) - {"event.dataset", s.operation_field, s.literals.get("parent_name")}):
            failures.append(
                {
                    "dataset": s.dataset,
                    "reason": "ambiguous_target" if ambiguous else "insufficient_target",
                    "fields": sorted(ambiguous + missing),
                }
            )
            continue
        if s.scope == "host.id":
            cleaned_evidence = _NON_OS_WINDOWS_RE.sub(" ", e["evidence"])
            platforms = {
                "macos" if v.lower() in {"osx", "mac os"} else v.lower() for v in _SUPPORTED_OS_RE.findall(cleaned_evidence)
            }
            has_unsupported = bool(_UNSUPPORTED_OS_RE.search(e["evidence"]))
            ev_platform = "macos" if (e["platform"] or "").lower() in {"osx", "mac os"} else (e["platform"] or "").lower()
            if has_unsupported or len(platforms) > 1 or (ev_platform and ev_platform not in platforms):
                failures.append({"dataset": s.dataset, "reason": "unsupported_platform"})
                continue
            if platforms:
                terms["host.os.type"] = platforms.pop()
        invalid = _missing(s, {"@timestamp", s.scope, *terms})
        if invalid:
            failures.append({"dataset": s.dataset, "reason": "missing_or_incompatible_fields", "fields": invalid})
            continue
        candidates.append(Selection(obs, s, terms))
    if len(candidates) > 1:
        return None, [{"reason": "ambiguous_dataset", "datasets": [s.stream.dataset for s in candidates]}]
    if not candidates:
        return None, failures or [{"reason": "unavailable_family"}]
    return candidates[0], []


def _sigma(title: str, selection: Selection) -> dict[str, Any]:
    # The caller applies host or tenant scoping and the approved time window.
    return {
        "title": title,
        "status": "experimental",
        "description": "Check the selected operation against approved changes and expected workflows.",
        "logsource": {"service": selection.stream.dataset.replace(".", "_").replace("-", "_")},
        "detection": {"selection": {k + "|cased": v for k, v in sorted(selection.terms.items())}, "condition": "selection"},
        "falsepositives": ["Authorized operations, scheduled automation and support workflows"],
        "level": "low",
    }


def _candidate(steps: list[Selection], seconds: int | None = None) -> dict[str, Any]:
    first = steps[0]
    s = first.stream
    keys: list[str] = [s.scope]
    title = s.dataset + " · " + " then ".join(x.terms[s.operation_field] for x in steps)
    documents = [_sigma(title, step) for step in steps]
    clauses = []
    for doc, step in zip(documents, steps, strict=True):
        # Stable ordering preserves existing rule IDs. Use the same validated
        # backend for a single event and each event inside a sequence. The
        # inventory was checked for these fields when the step was selected.
        result = SigmaTranspiler().transpile(yaml.safe_dump(doc), ["elastic_eql"], step.terms)["elastic_eql"]
        if not result.success or not result.query or not result.query.startswith("any where "):
            raise ValueError("No supported exact Elastic translation")
        # A backend alias, dropped predicate, wildcard or changed operator
        # invalidates the mapping. Keep the inventory as the authority.
        remaining = result.query.removeprefix("any where ")
        for i, (field, literal) in enumerate(sorted(step.terms.items())):
            prefix = (" and " if i else "") + field + " == "
            if not remaining.startswith(prefix):
                raise ValueError("Translation changed a mapped predicate")
            value, end = json.JSONDecoder().raw_decode(remaining[len(prefix) :])
            if value != literal:
                raise ValueError("Translation changed a mapped literal")
            remaining = remaining[len(prefix) + end :]
        if remaining:
            raise ValueError("Unexpected extra predicate")
        clauses.append(result.query)
    query = clauses[0]
    if seconds is not None:
        assert s.principal
        keys.append(s.principal)
        present = "".join(f' and {k} != null and {k} != ""' for k in keys)
        query = f"sequence by {', '.join(keys)} with maxspan={seconds}s\n" + "\n".join(
            "  [" + clause + present + "]" for clause in clauses
        )
    key = hashlib.sha256((s.scope + "\n" + query).encode()).hexdigest()
    documents[0]["id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, key))
    terms = [step.terms for step in steps]
    targets = [
        " and ".join(f"{k} = {v}" for k, v in sorted(step.terms.items()) if k not in {"event.dataset", s.operation_field})
        for step in steps
    ]
    condition = " followed by ".join(f"{step.terms[s.operation_field]} with {target}" for step, target in zip(steps, targets))
    if seconds:
        condition += f" within {seconds} seconds for the same {', '.join(keys)}"
    return {
        "id": "GEN-" + key[:16],
        "title": title,
        "eql": query,
        "terms": terms,
        "hypothesis": f"If the reported behavior occurred in scope, {s.dataset} should record {condition}. Which matches lack an authorized explanation?",
        "fields": sorted({"@timestamp", *keys, *(k for term in terms for k in term)}),
        "scope_field": s.scope,
        "join_fields": keys if seconds else [],
        "maxspan_seconds": seconds,
        "assumptions": [
            "Exact case and normalized field values match the declared stream.",
            "Only the listed terms constrain each event. Confirm actor roles, target qualifiers and outcomes separately.",
            "Apply the permitted time window and asset or tenant scope outside the query.",
        ]
        + (["The same subject maps to stable join keys. Event timestamps preserve the reported order."] if seconds else []),
        "evidence": [[step.observation.reference for step in steps]],
        "sigma": None if seconds else documents[0],
    }


def _sequence(steps: list[Selection]) -> tuple[int | None, str]:
    if len(steps) != 2:
        return None, "requires_two_supported_steps"
    first, second = steps
    one, two = first.observation.event, second.observation.event
    source = one["evidence"]
    middle = source[one["object_start"] - one["start"] + len(one["object"]) : two["action_start"] - two["start"]]
    if not re.fullmatch(r"\s*,?\s*(?:and\s+)?then\s+", middle, re.I):
        return None, "ambiguous_order"
    if (
        not one["subject"]
        or one["subject"] != two["subject"]
        or not source[: one["action_start"] - one["start"]].rstrip().endswith(one["subject"])
    ):
        return None, "unconfirmed_shared_subject"
    s = first.stream
    if s.dataset != second.stream.dataset or not s.principal or _missing(s, {s.principal}):
        return None, "missing_common_join_field"
    tail = source[two["object_start"] - two["start"] :]
    target = re.split(r"\s+within\s+", two["object"], maxsplit=1, flags=re.I)[0]
    if not re.fullmatch(
        re.escape(target) + r"\s+within\s+[1-9]\d{0,3}\s+(?:seconds?|minutes?|hours?)\.?$",
        tail,
        re.I,
    ):
        return None, "missing_or_ambiguous_time_bound"
    spans = re.findall(r"\bwithin\s+([1-9][0-9]{0,3})\s+(seconds?|minutes?|hours?)\b", source, re.I)
    if len(spans) != 1:
        return None, "missing_or_ambiguous_time_bound"
    amount, unit = spans[0]
    seconds = int(amount) * {"s": 1, "m": 60, "h": 3600}[unit[0].lower()]
    if seconds > 3600:
        return None, "outside_one_hour_limit"
    return seconds, ""


def compose(observations: list[Observation], inventory: Inventory) -> dict[str, Any]:
    """Generate single-event questions and only explicitly supported correlations."""
    rules: dict[str, dict[str, Any]] = {}
    gaps = []
    grouped: dict[tuple[str, int], list[Selection]] = defaultdict(list)
    requested: dict[tuple[str, int], Observation] = {}
    counts: dict[tuple[str, int], int] = defaultdict(int)

    def save(steps: list[Selection], seconds: int | None = None) -> None:
        rule = _candidate(steps, seconds)
        if rule["id"] in rules:
            rules[rule["id"]]["evidence"].extend(rule["evidence"])
        else:
            rules[rule["id"]] = rule

    for obs in observations:
        e = obs.event
        key = (obs.source, e["passage_id"])
        counts[key] += 1
        if re.search(r"\b(?:then|followed by|before|after|subsequently)\b", e["evidence"], re.I):
            requested[key] = obs
        choice, failures = _select(obs, inventory)
        if choice:
            save([choice])
            grouped[key].append(choice)
        else:
            gaps.append({"event": obs.reference, "family": e["family"], "operation": e["action"], "details": failures})
    for key, obs in requested.items():
        pair = sorted(grouped[key], key=lambda x: x.observation.event["action_start"])
        seconds, reason = _sequence(pair if counts[key] == 2 else [])
        if seconds:
            save(pair, seconds)
        else:
            gap: dict[str, Any] = {"event": obs.reference, "correlation": reason}
            if reason == "missing_common_join_field":
                gap["required_principals"] = [step.stream.principal for step in pair]
            gaps.append(gap)
    return {"candidates": list(rules.values()), "gaps": gaps}
