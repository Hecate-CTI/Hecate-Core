"""ECS field and source constraints used by the Elastic Sigma backend."""

import re
from dataclasses import dataclass
from typing import Any

from sigma.modifiers import SigmaContainsModifier
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.processing.conditions import (
    IncludeFieldCondition,
    LogsourceCondition,
    MatchStringCondition,
    RuleContainsFieldCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, ConvertTypeTransformation, FieldMappingTransformation
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem
from sigma.types import SigmaNumber, SigmaString, SigmaType


@dataclass
class _WindowsHashes(DetectionItemTransformation):
    prefix: str

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        # The Sysmon Hashes string can contain several algorithm=value pairs.
        # Only complete typed digest searches have an exact ECS equivalent.
        if detection_item.modifiers != [SigmaContainsModifier] or detection_item.negated:
            return None
        fields = []
        for value in detection_item.value:
            match = re.fullmatch(
                r"\*(MD5=[0-9a-f]{32}|SHA1=[0-9a-f]{40}|SHA256=[0-9a-f]{64})\*",
                str(value),
                re.IGNORECASE,
            )
            if not match:
                return None
            algo, digest = match[1].split("=")
            fields.append(SigmaDetectionItem(field=f"{self.prefix}.{algo.lower()}", modifiers=[], value=[SigmaString(digest)]))
        return SigmaDetection(detection_items=fields, item_linking=detection_item.value_linking) if fields else None


class _EcsStringValues(ConvertTypeTransformation):
    """Only numeric keywords require stringification. Preserve typed regex, CIDR and ECS numbers."""

    def apply_value(self, field: str | None, val: SigmaType) -> Any:
        if not isinstance(val, SigmaNumber) or field in {
            "source.port",
            "destination.port",
            "process.pid",
            "process.parent.pid",
        }:
            return None
        return super().apply_value(field, val)


def uses_windows_event_data(rule: Any) -> bool:
    """Only use raw Winlog fields for fully specified event schemas."""
    from hecate_agent.core.sigma_predicates import detection_items
    from hecate_agent.core.sigma_semantics import WINDOWS_EVENT_FIELDS

    source = rule.logsource
    if source.product != "windows":
        return False
    fields = {item.field for item in detection_items(rule)}
    if not {"EventID", "Channel", "Provider_Name"} <= fields:
        return False
    if source.category == "process_access":
        return {"SourceImage", "TargetImage"} <= fields <= set(WINDOWS_EVENT_FIELDS["process_access"])
    if source.service != "security":
        return False
    return any(
        key in fields and fields <= set(WINDOWS_EVENT_FIELDS[category])
        for key, category in (
            ("AccessMask", "windows_file_read"),
            ("NewValue", "windows_registry_value"),
            ("TaskExecCommand", "windows_task_change"),
        )
    )


def windows_event_pipeline() -> ProcessingPipeline:
    """Keep both process roles and audited object fields in their original record."""
    from hecate_agent.core.sigma_semantics import WINDOWS_EVENT_FIELDS

    mapping = {
        key: f"winlog.event_data.{key}"
        for fields in WINDOWS_EVENT_FIELDS.values()
        for key in fields
    }
    mapping.update(EventID="event.code", Channel="winlog.channel", Provider_Name="winlog.provider_name")
    return ProcessingPipeline(
        items=[
            ProcessingItem(transformation=FieldMappingTransformation(mapping)),
            ProcessingItem(transformation=_EcsStringValues(target_type="str")),
        ]
    )


def _strip_caseless_suffix(mapping: dict[str, Any]) -> dict[str, Any]:
    """Use plain ECS keyword fields instead of Elastic Defend-only .caseless subfields."""
    cleaned: dict[str, Any] = {}
    for key, value in mapping.items():
        if isinstance(value, str):
            cleaned[key] = value.removesuffix(".caseless")
        elif isinstance(value, list):
            cleaned[key] = [v.removesuffix(".caseless") if isinstance(v, str) else v for v in value]
        else:
            cleaned[key] = value
    return cleaned


def windows_pipeline() -> ProcessingPipeline:
    pipeline = ecs_windows()
    for item in pipeline.items:
        if item.identifier == "values_to_str" and isinstance(item.transformation, ConvertTypeTransformation):
            item.transformation = _EcsStringValues(target_type="str")
        elif isinstance(item.transformation, FieldMappingTransformation) and any(
            ".caseless" in str(v) for v in item.transformation.mapping.values()
        ):
            item.transformation = FieldMappingTransformation(_strip_caseless_suffix(item.transformation.mapping))
    hash_items = [
        ProcessingItem(
            transformation=_WindowsHashes(prefix),
            rule_conditions=[LogsourceCondition(product="windows", category=category)],
            field_name_conditions=[IncludeFieldCondition(fields=["Hashes", "Hash"])],
        )
        for category, prefix in [("process_creation", "process.hash"), ("image_load", "file.hash")]
    ]
    normalized_fields = [
        "process.hash.md5",
        "process.hash.sha1",
        "process.hash.sha256",
        "file.hash.md5",
        "file.hash.sha1",
        "file.hash.sha256",
        "dns.answers.data",
    ]
    return (
        ProcessingPipeline(
            items=[
                *hash_items,
                ProcessingItem(
                    rule_conditions=[LogsourceCondition(product="windows", category="dns_query")],
                    detection_item_conditions=[
                        MatchStringCondition(cond="all", pattern=r"^\*(?:[0-9]{1,3}\.){3}[0-9]{1,3}\*\Z")
                    ],
                    transformation=FieldMappingTransformation({"QueryResults": "dns.answers.data"}),
                ),
                ProcessingItem(
                    rule_conditions=[RuleContainsFieldCondition(field) for field in normalized_fields],
                    rule_condition_linking=any,
                    transformation=AddConditionTransformation({"host.os.type": "windows"}),
                ),
            ]
        )
        + pipeline
    )


def registry_details(collection: Any) -> None:
    """Search registry values where Elastic's Sysmon pipeline puts them.

    It moves Details to registry.data.strings and writes a DWORD as a plain
    number (github.com/elastic/beats x-pack/winlogbeat/module/sysmon/ingest).
    """
    from hecate_agent.core.sigma_predicates import detection_items

    for rule in collection.rules:
        for item in detection_items(rule):
            if item.field != "Details":
                continue
            values = []
            for value in item.value:
                text = str(value)
                number = re.fullmatch(r"DWORD \((0x[0-9a-f]{8})\)", text, re.IGNORECASE)
                if number:
                    value = SigmaString(str(int(number[1], 16)))
                elif re.search(r"[DQ]WORD", text, re.IGNORECASE):
                    raise ValueError("Elastic stores registry numbers in decimal; match a complete DWORD (0x00000000) value")
                values.append(value)
            item.field, item.value = "registry.data.strings", values


def audit_datasets(category: str | None, product: str | None, service: str | None) -> tuple[str, ...]:
    """Resolve known integration streams, preserving native mappings for other sources."""
    if category not in ("cloud_audit", "identity_audit"):
        return ()
    datasets = {
        "aws": ["aws.cloudtrail"],
        "azure": ["azure.auditlogs"] if category == "identity_audit" else ["azure.auditlogs", "azure.activitylogs"],
        "m365": ["o365.audit"],
    }
    if category == "identity_audit":
        del datasets["aws"]
    if product:
        aliases = {"office365": "m365", "o365": "m365", "azuread": "azure", "entra": "azure"}
        supported = datasets.get(aliases.get(product, product), [])
    else:
        supported = [name for group in datasets.values() for name in group]
    if service:
        supported = [name for name in supported if service in (name, name.split(".")[-1])]
    return tuple(supported)


def audit_pipeline(category: str, supported: tuple[str, ...]) -> ProcessingPipeline:
    mapping = {"eventName": "event.action"}
    if supported == ("aws.cloudtrail",):
        # Set by the CloudTrail ingest pipeline of Elastic's AWS integration.
        mapping.update(
            {
                "awsRegion": "cloud.region",
                "sourceIPAddress": "source.address",
                "requestParameters": "aws.cloudtrail.request_parameters",
            }
        )
    if category == "cloud_audit":
        mapping.update({"eventSource": "event.provider", "userAgent": "user_agent.original"})
    return ProcessingPipeline(
        items=[
            ProcessingItem(transformation=FieldMappingTransformation(mapping)),
            ProcessingItem(transformation=AddConditionTransformation({"event.dataset": list(supported)})),
        ]
    )
