#!/usr/bin/env python3
"""Report how each Sigma rule converts on each target. Offline; changes nothing.

    python scripts/conversion_report.py evals/outputs/*/rules --json report.json
    python scripts/conversion_report.py --fields

The first form reads rule files. ``--fields`` instead converts one single-field
rule for every field the generator offers the model.

``converted`` is Core's own verdict. ``parsed`` comes from a real parser: Elastic
queries are parsed when the optional ``eql`` package is installed, and everything
else is ``unverified``, which never means valid. A parser proves syntax only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from hecate_agent.agents.llm.sigma.logsources import _LOGSOURCE_FIELDS
from hecate_agent.core.sigma_transpiler import SigmaTranspiler

TARGETS = list(SigmaTranspiler.SUPPORTED_TARGETS)
_SYSMON = {"process_creation", "network_connection", "dns_query", "file_event", "registry_event", "image_load"}
#: How each target's queries scope to one OS. Targets that never do are absent.
_OS_SCOPE = {
    "crowdstrike_cql": re.compile(r"event_platform\s*=\s*/\^(\w+)\$/", re.I),
    "elastic_eql": re.compile(r'host\.os\.type\s*(?::|==)\s*"(\w+)"', re.I),
    "sentinelone_s1ql": re.compile(r'EndpointOS\s*=\s*"(\w+)"', re.I),
}
_OS_NAMES = {"win": "windows", "lin": "linux", "mac": "macos", "osx": "macos"}
_QUOTED_FIELD = re.compile(r'"([\w.\-]+)"(?=\s*(?:!=|=|:|<|>|\bin\b))', re.I)
_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|/(?:\\.|[^/\\\n])*/i?')


def rule_fields(document: Dict[str, Any]) -> List[str]:
    """Every Sigma field name a rule's selections use, without modifiers."""
    found: Dict[str, None] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, dict):
                    walk(value)
                else:
                    found.setdefault(str(key).split("|", 1)[0])
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for name, block in (document.get("detection") or {}).items():
        if name != "condition":
            walk(block)
    return [name for name in found if name]


def unmapped_fields(query: str, fields: Iterable[str], target: str, category: str) -> List[str]:
    """Sigma field names left as they were in the native query.

    CrowdStrike's CommandLine and Splunk's Sysmon names are the native names, so
    they are not listed. On Splunk the rest depends on the add-ons in use.
    """
    if target == "splunk_spl" and category in _SYSMON:
        return []
    names = _LITERAL.sub(" ", _QUOTED_FIELD.sub(r"\1", query))
    return [
        name
        for name in fields
        if not (target == "crowdstrike_cql" and name == "CommandLine" and category == "process_creation")
        and re.search(rf"(?<![\w.\-]){re.escape(name)}(?![\w\-])", names)
    ]


def parse_query(target: str, query: str) -> Tuple[str, Optional[str]]:
    """``(ok | failed | unverified, detail)`` from a real parser."""
    if target != "elastic_eql":
        return "unverified", None
    try:
        import eql
        from eql.parser import elasticsearch_syntax
    except ImportError:
        return "unverified", "eql package not installed"
    try:
        with elasticsearch_syntax:
            eql.parse_query(query)
    except eql.EqlError as exc:
        return "failed", " ".join(str(exc).split())[:240]
    return "ok", None


def report_rule(name: str, raw: str, transpiler: SigmaTranspiler) -> List[Dict[str, Any]]:
    """One row per target for one rule."""
    document = yaml.safe_load(raw)
    if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
        raise ValueError(f"{name}: not a Sigma detection rule")
    source = document.get("logsource") or {}
    category, declared = str(source.get("category") or ""), source.get("product")
    fields = rule_fields(document)
    rows = []
    for target, result in transpiler.transpile(raw, targets=TARGETS).items():
        query = result.query or ""
        parsed, detail = parse_query(target, query) if query else ("not_converted", None)
        scope = _OS_SCOPE.get(target)
        match = scope.search(query) if scope else None
        found = match.group(1).lower() if match else None
        os_scope = _OS_NAMES.get(found, found) if found else None
        rows.append(
            {
                "rule": name,
                "target": target,
                "category": category,
                "declared_os": declared,
                "converted": bool(result.success),
                "parsed": parsed,
                "parse_error": detail,
                "unmapped_fields": unmapped_fields(query, fields, target, category),
                "event_data_fields": sorted(set(re.findall(r"winlog\.event_data\.\w+", query))),
                "os_scope": os_scope,
                "os_added": bool(os_scope and not declared),
                "error": result.error_message,
                "query": result.query,
            }
        )
    return rows


def _table(header: List[str], rows: List[List[str]]) -> str:
    return "\n".join("| " + " | ".join(row) + " |" for row in [header, ["---"] * len(header), *rows])


def summarize(rows: List[Dict[str, Any]]) -> str:
    """The per-target Markdown table, then the distinct conversion errors."""
    body = []
    for target in TARGETS:
        mine = [r for r in rows if r["target"] == target]
        parsed = Counter(r["parsed"] for r in mine)
        body.append(
            [
                target,
                f"{sum(r['converted'] for r in mine)}/{len(mine)}",
                *(str(parsed[state]) for state in ("ok", "failed", "unverified")),
                str(sum(bool(r["unmapped_fields"]) for r in mine)),
                str(sum(r["os_added"] for r in mine)),
            ]
        )
    header = ["Target", "Converted", "Parsed", "Parse failed", "Unverified", "Unmapped fields", "OS added"]
    errors = Counter((r["target"], " ".join(str(r["error"]).split())[:110]) for r in rows if r["error"])
    lines = [_table(header, body)]
    if errors:
        lines += ["", "Conversion errors:", *(f"- {n}x {target}: {text}" for (target, text), n in errors.most_common())]
    return "\n".join(lines)


def _probe_value(name: str) -> Any:
    lowered = name.lower()
    if "port" in lowered or lowered in {"sc-status", "logontype"}:
        return 443
    if lowered in {"c-ip", "src_ip", "dst_ip", "ipaddress", "sourceipaddress"} or name.endswith("Ip"):
        return "203.0.114.9"
    if lowered in {"initiated", "signed", "privileged"}:
        return "true"
    return "\\probe.exe" if "image" in lowered else "probevalue"


def field_rows(transpiler: SigmaTranspiler) -> List[Dict[str, Any]]:
    """Convert one single-field rule for every field offered to the model."""
    rows = []
    for category, offered in _LOGSOURCE_FIELDS.items():
        for entry in re.split(r",\s*(?![^()]*\))", offered):
            name = re.sub(r"\s*\(.*", "", entry, flags=re.S).strip()
            value = _probe_value(name)
            key = f"{name}|endswith" if isinstance(value, str) and value.startswith("\\") else name
            raw = yaml.safe_dump(
                {
                    "title": f"{category} {name}",
                    "logsource": {"category": category},
                    "detection": {"selection": {key: value}, "condition": "selection"},
                }
            )
            rows += [{**row, "field": name} for row in report_rule(f"{category}.{name}", raw, transpiler)]
    return rows


def field_table(rows: List[Dict[str, Any]]) -> str:
    """Fields converted per category and target; ``*`` marks raw names left in a query."""
    body = []
    for category in dict.fromkeys(r["category"] for r in rows):
        cells = [category]
        for target in TARGETS:
            mine = [r for r in rows if r["category"] == category and r["target"] == target]
            mark = "*" if any(r["converted"] and r["unmapped_fields"] for r in mine) else ""
            cells.append(f"{sum(r['converted'] for r in mine)}/{len(mine)}{mark}")
        body.append(cells)
    return _table(["Category", *TARGETS], body)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("paths", nargs="*", type=Path, help="Rule files, or directories of .yml rules")
    parser.add_argument("--fields", action="store_true", help="Report field coverage instead of rule files")
    parser.add_argument("--json", type=Path, dest="json_path", help="Write every row here as JSON")
    args = parser.parse_args(argv)
    if args.fields == bool(args.paths):
        parser.error("give rule paths or --fields, not both")

    transpiler = SigmaTranspiler()
    unreadable: List[str] = []
    if args.fields:
        rows = field_rows(transpiler)
        print(field_table(rows))
    else:
        files: List[Path] = []
        for path in args.paths:
            files += sorted([*path.rglob("*.yml"), *path.rglob("*.yaml")]) if path.is_dir() else [path]
        if not files:
            parser.error("no rule files found")
        rows = []
        for file in files:
            try:
                rows += report_rule(str(file), file.read_text(encoding="utf-8"), transpiler)
            except (OSError, ValueError, yaml.YAMLError) as exc:
                unreadable.append(f"{file}: {exc}")
        print(f"{len(files) - len(unreadable)} rule(s)\n\n{summarize(rows)}")
    if args.json_path:
        args.json_path.write_text(json.dumps({"rows": rows, "unreadable": unreadable}, indent=2) + "\n", encoding="utf-8")
    for line in unreadable:
        print(f"unreadable: {line}", file=sys.stderr)
    return 1 if unreadable else 0


if __name__ == "__main__":
    raise SystemExit(main())
