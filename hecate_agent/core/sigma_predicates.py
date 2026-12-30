"""Typed predicates needed where the default pySigma rendering loses meaning."""

from __future__ import annotations

import json
import re
from typing import Any, Iterator

from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.types import SigmaBool, SigmaCasedString, SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars


def detection_items(rule: Any) -> Iterator[Any]:
    pending = list(rule.detection.detections.values())
    while pending:
        item = pending.pop()
        if hasattr(item, "detection_items"):
            pending.extend(item.detection_items)
        else:
            yield item


def basename(value: Any) -> SigmaString | None:
    """A separator followed by one complete name is lossless on a basename field."""
    if isinstance(value, SigmaString) and len(value.s) == 2 and value.s[0] == SpecialChars.WILDCARD_MULTI:
        suffix = value.s[1]
        if isinstance(suffix, str) and re.fullmatch(r"[/\\][^/\\]+", suffix):
            return value[2:]
    return None


def map_dns_image(rule: Any) -> None:
    """FDR DNS events carry ContextBaseFileName, never a full process path."""
    for item in detection_items(rule):
        if item.field != "Image":
            if item.field != "QueryName":
                raise ValueError("Unsupported FDR DNS field")
            continue
        values = []
        for value in item.value:
            name = basename(value)
            if name is not None:
                values.append(name)
            elif isinstance(value, SigmaRegularExpression):
                raw = str(value.regexp)
                prefix = r"^(.*[\\/])?"
                if (
                    not raw.startswith(prefix)
                    or not raw.endswith("$")
                    or "/" in raw[len(prefix) :]
                    or r"\\" in raw[len(prefix) :]
                ):
                    raise ValueError("DNS basename cannot preserve a path regex")
                values.append(SigmaRegularExpression("^" + raw[len(prefix) :], flags=value.flags))
            elif isinstance(value, SigmaString) and not value.contains_special() and not re.search(r"[/\\]", str(value)):
                values.append(value)
            else:
                raise ValueError("DNS basename cannot preserve the image path predicate")
        item.field = "ContextBaseFileName"
        item.value = values


def requires_dns_name(node: Any) -> bool:
    """True only when every match already needs a positive QueryName predicate."""
    if isinstance(node, ConditionAND):
        return any(requires_dns_name(child) for child in node.args)
    if isinstance(node, ConditionOR):
        return bool(node.args) and all(requires_dns_name(child) for child in node.args)
    return getattr(node, "field", None) == "QueryName" and isinstance(
        getattr(node, "value", None), (SigmaString, SigmaRegularExpression)
    )


def needs_spl_where(node: Any, nested: bool = False) -> bool:
    """A piped regex is a global filter. It cannot represent an OR or a negated branch."""
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        below = nested or isinstance(node, (ConditionOR, ConditionNOT))
        return any(needs_spl_where(child, below) for child in node.args)
    return nested and isinstance(getattr(node, "value", None), SigmaRegularExpression)


def spl_where(node: Any) -> str:
    """Render the entire mapped expression together, without hoisting any branch."""
    if isinstance(node, (ConditionAND, ConditionOR)):
        op = " AND " if isinstance(node, ConditionAND) else " OR "
        return "(" + op.join(spl_where(child) for child in node.args) + ")"
    if isinstance(node, ConditionNOT):
        return "NOT (" + spl_where(node.args[0]) + ")"
    field = getattr(node, "field", None)
    if not field or not re.fullmatch(r"[\w.:-]+", field):
        raise ValueError("Unsupported SPL field in mixed regex condition")
    ref = "'" + field + "'"
    value = node.value
    if isinstance(value, SigmaRegularExpression):
        pattern = value.escape(escape_escape_char=False)
    elif isinstance(value, SigmaCasedString):
        pattern = "^" + str(value.to_regex().regexp) + "$"
    elif isinstance(value, SigmaString):
        pattern = "(?i)^" + str(value.to_regex().regexp) + "$"
    elif isinstance(value, SigmaNumber):
        return f"({ref}={value})"
    elif isinstance(value, SigmaBool):
        return f'({ref}="{str(value.boolean).lower()}")'
    else:
        raise ValueError("Unsupported SPL operand in mixed regex condition")
    return f"(isnotnull({ref}) AND match({ref}, {json.dumps(pattern, ensure_ascii=False)}))"


def slash_pattern(raw: str) -> str:
    """Preserve regex backslashes, escaping only unescaped literal delimiters."""
    return re.sub(r"(?<!\\)((?:\\\\)*)/", lambda m: m[1] + r"\/", raw)


def scope_eql(query: str, predicate: str) -> str:
    """Scope the whole expression, retaining an existing pipeline OS filter."""
    stripped = query.lstrip()
    if stripped.startswith("sequence") and (len(stripped) == 8 or stripped[8].isspace()):
        raise ValueError("Cannot scope an EQL sequence query with a single-event predicate")
    category, sep, body = query.partition(" where ")
    if not sep or not body or "\n" in category or "[" in category:
        raise ValueError("Expected an EQL event category and predicate")
    prefix = re.match(r'^host\.os\.type:"(?:windows|linux|macos)" and ', body)
    if prefix:
        os_clause = prefix[0].removesuffix(" and ")
        remaining = [part for part in predicate.split(" and ") if part != os_clause]
        if not remaining:
            return query
        # The pipeline wraps mixed OR expressions before joining the OS filter.
        return category + sep + prefix[0] + " and ".join(remaining) + " and (" + body[prefix.end() :] + ")"
    return category + sep + predicate + " and (" + body + ")"


def scope_mde_writes(query: str) -> str:
    table, sep, body = query.partition("| where ")
    if not sep or not body:
        raise ValueError("Expected an MDE file predicate")
    return table + sep + 'ActionType in~ ("FileCreated", "FileModified") and (' + body + ")"


def scope_spl_dns(query: str) -> str:
    base, sep, pipeline = query.partition("\n|")
    return "QueryName=*" + (f" ({base})" if base.strip() not in {"", "*"} else "") + sep + pipeline
