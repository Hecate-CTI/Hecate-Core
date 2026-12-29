"""The checks every version's hunts go through: parses, known fields only, quote is in the report."""

from __future__ import annotations

import re
from typing import Any

from hecate_agent.core.native_fields import _native
from hecate_agent.core.query_validator import _parse_eql


def elastic_fields() -> frozenset[str]:
    """The Elastic fields Hecate knows, for every log source. The prompt version is given the same list."""
    fields = _native("elastic_eql", "cloud_audit", "windows")
    assert fields
    return fields | {"@timestamp"}


def _squash(text: str) -> str:
    return " ".join(text.split()).lower()


def used_fields(query: str) -> set[str]:
    bare = re.sub(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\])*"', '""', query)
    return set(re.findall(r"(?<![\w.@])@?[A-Za-z_][\w@]*(?:\.[\w@]+)+|@timestamp", bare))


def check(hunt: dict[str, Any], report: str) -> dict[str, Any]:
    parser, error = _parse_eql(hunt["query"])
    unknown = sorted(used_fields(hunt["query"]) - elastic_fields())
    quote = _squash(hunt.get("quote") or "")
    return {
        "parses": None if not parser else error is None,
        "parse_error": error,
        "unknown_fields": unknown,
        "quote_in_report": bool(quote) and quote in _squash(report),
    }
