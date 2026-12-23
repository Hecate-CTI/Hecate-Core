"""Small counterexamples for common detection mistakes, independent of model output."""

from __future__ import annotations

import ipaddress
import itertools
import re
from typing import Any, Iterator

from hecate_agent.core.sigma_evaluator import (
    ConditionEvaluator,
    base_field,
    extract_modifiers,
    match_field_value,
)


def _contexts(names: list[str]) -> Iterator[dict[str, bool]]:
    # Bound work on generated rules. Large conditions get representative
    # contexts, not an exponential truth table or a claim of exhaustive proof.
    if len(names) <= 6:
        for row in itertools.product((True, False), repeat=len(names)):
            yield dict(zip(names, row))
    else:
        yield dict.fromkeys(names, True)
        yield dict.fromkeys(names, False)
        yield {name: not name.lower().startswith("filter") for name in names}


def _admits(
    detection: dict[str, Any], field: str, ordinary: Any, comparison: Any, *, selection: str | None = None
) -> bool:
    """Can this field make a nonmatch fire while other selections stay fixed?

    Preserve the full Boolean condition, including OR, NOT and wildcards.
    A selection map is a conjunction. For lists of maps, retain each alternative.
    Other predicates in a map are held satisfied. This is a field-level lint,
    not evidence that a full event was observed.
    """
    condition = detection.get("condition")
    if not isinstance(condition, str) or "|" in condition:
        return False
    fixed: dict[str, tuple[bool, bool]] = {}
    free: list[str] = []
    for name, block in detection.items():
        if name in ("condition", "timeframe"):
            continue
        alternatives = block if isinstance(block, list) else [block]
        pairs = []
        for item in alternatives:
            if not isinstance(item, dict):
                continue
            predicates = [
                (value, extract_modifiers(key)) for key, value in item.items()
                if base_field(key).lower() == field
            ]
            if not predicates:
                continue

            def matches(sample: Any) -> bool:
                for value, mods in predicates:
                    if "exists" in mods:
                        if (sample is not None) != value:
                            return False
                    elif sample is None:
                        if value is not None:
                            return False
                    elif not match_field_value(value, sample, mods):
                        return False
                return True

            # When testing an exclusion, change only its result. Independent
            # positive OR branches must stay at their missing-address state.
            sample = comparison if selection is None or selection == name else ordinary
            pairs.append((matches(ordinary), matches(sample)))
        if pairs:
            fixed[name] = (any(p[0] for p in pairs), any(p[1] for p in pairs))
        else:
            free.append(name)
    if not any(a != b for a, b in fixed.values()):
        return False
    try:
        tokens = ConditionEvaluator.tokenize(condition)
    except ValueError:
        return False
    for context in _contexts(free):
        def fires(index: int) -> bool:
            states = {**context, **{k: pair[index] for k, pair in fixed.items()}}
            return ConditionEvaluator(condition, states, tokens=tokens).evaluate()

        try:
            if fires(0) and not fires(1):
                return True
        except ValueError:
            # Unsupported expressions belong to the condition validator.
            return False
    return False


def precision_problem(detection: dict[str, Any], category: str, description: str = "") -> str | None:
    """Check literal ambiguity and unsafe destination exclusions before generation."""
    if category not in {"network_connection", "webserver", "proxy", "process_creation"}:
        return None
    from hecate_agent.core.sigma_semantics import blocks

    for name, item in blocks(detection):
        for key, raw in item.items():
            field = base_field(key).lower()
            mods = extract_modifiers(key)
            values = raw if isinstance(raw, list) else [raw]
            if not all(isinstance(value, str) for value in values):
                continue
            if category == "network_connection" and field == "destinationip" and "cidr" in mods:
                if "not" not in str(detection.get("condition", "")).lower():
                    continue
                for value in values:
                    try:
                        address = str(ipaddress.ip_network(value, strict=False).network_address)
                    except ValueError:
                        continue
                    if any(
                        _admits(detection, field, bad, address, selection=name)
                        for bad in (None, "invalid-address")
                    ):
                        return (
                            "A destination exclusion accepts missing or malformed DestinationIp. "
                            "Require a positive IP or CIDR match on the same branch before excluding ranges."
                        )
            if "contains" not in mods:
                continue
            if field == "cs-cookie" and ";" in values:
                if _admits(detection, field, "session=abc; lang=en", "session=abc"):
                    return "An ordinary cookie separator satisfies the rule. Match the relevant cookie value."
            if field == "cs-uri-query":
                for quote in ("'", "%27"):
                    if quote in values and _admits(
                        detection, field, f"filter[name]=O{quote}Brien", "filter[name]=Obrien"
                    ):
                        return "An apostrophe in an ordinary filter value suffices. Require corroborating syntax."
                if re.search(r"\b(?:parameter|minion[ _-]?id|registration id)\b", description, re.I):
                    for sep in (";", "%3b", "|", "%7c"):
                        if sep in values and _admits(
                            detection, field, f"id=normal&note=a{sep}b", "id=normal&note=ab"
                        ):
                            return "An unrelated query parameter can trigger the rule. Scope the test to the named value."
            if category == "process_creation" and field == "parentimage":
                # A bare service name can occur in an unrelated parent directory.
                if re.search(r"\b(?:spawn\w*|child|parent)\b", description, re.I):
                    for token in values:
                        if re.fullmatch(r"[\w.-]+", token) and _admits(
                            detection, field, f"/opt/{token}/reporter", "/opt/other/reporter"
                        ):
                            return "ParentImage accepts a directory name alone. Match the executable basename or full path."
            if category == "process_creation" and field == "commandline":
                for flag in values:
                    if not re.fullmatch(r"-[a-zA-Z]", flag):
                        continue
                    # Preserve co-required command-line literals in separate
                    # selectors when testing whether a filename supplies a flag.
                    args = [
                        arg for _, other in blocks(detection) for k, v in other.items()
                        if base_field(k).lower() == field and "contains" in extract_modifiers(k)
                        for arg in (v if isinstance(v, list) else [v])
                        if isinstance(arg, str) and not arg.startswith("-") and flag not in arg
                    ]
                    for arg in ["", *args[:8]]:
                        if _admits(detection, field, f"app {arg} report{flag}ata.txt", f"app {arg} report.txt"):
                            return "A short option matches inside a filename. Require argument boundaries for the switch."
    return None

def context_review(detection: dict[str, Any], category: str, level: str) -> str | None:
    """Keep low-priority investigation leads, flag broad claims for analyst review."""
    from hecate_agent.core.sigma_semantics import blocks

    if level not in {"medium", "high", "critical"}:
        return None
    fields = {str(k).lower() for _, block in blocks(detection) for k in block}
    if category == "file_event" and fields == {"targetfilename|startswith"}:
        return "Directory prefix alone also covers routine writes. Verify the writer, file type or approved changes."
    if category == "webserver" and {k.split("|")[0] for k in fields} == {"cs-method", "cs-uri-stem"}:
        return "Method and path alone include authorized requests. Verify identity and outcome or use as a low-priority lead."
    return None
