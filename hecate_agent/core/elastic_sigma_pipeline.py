"""ECS field and source constraints used by the Elastic Sigma backend."""

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from sigma.conditions import ConditionAND, ConditionOR
from sigma.modifiers import SigmaContainsModifier
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.processing.conditions import (
    IncludeFieldCondition,
    LogsourceCondition,
    RuleContainsFieldCondition,
    RuleProcessingCondition,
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


class _WindowsDnsAnswerIp(DetectionItemTransformation):
    """Map QueryResults|contains IPv4 literals to exact dns.answers.data matches."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        if detection_item.modifiers != [SigmaContainsModifier] or detection_item.negated:
            return None
        cleaned: list[SigmaType] = []
        for value in detection_item.value:
            raw = str(value)
            if not (raw.startswith("*") and raw.endswith("*")):
                return None
            try:
                addr = ipaddress.IPv4Address(raw[1:-1])
            except ipaddress.AddressValueError:
                return None
            cleaned.append(SigmaString(str(addr)))
        if not cleaned:
            return None
        return SigmaDetection(
            detection_items=[
                SigmaDetectionItem(
                    field="dns.answers.data",
                    modifiers=[],
                    value=cleaned,
                    value_linking=detection_item.value_linking,
                )
            ]
        )


def _requires_exact_channel(node: Any, expected: str) -> bool:
    if isinstance(node, ConditionAND):
        return any(_requires_exact_channel(child, expected) for child in node.args)
    if isinstance(node, ConditionOR):
        return bool(node.args) and all(_requires_exact_channel(child, expected) for child in node.args)
    return (
        getattr(node, "field", None) == "Channel"
        and isinstance(getattr(node, "value", None), SigmaString)
        and str(node.value) == expected
    )


class _RuleMissingChannelCondition(RuleProcessingCondition):
    """Skip adding winlog.channel when every detection branch already requires it."""

    def __init__(self, expected: str) -> None:
        super().__init__()
        self.expected = expected

    def match(self, rule: Any) -> bool:
        parsed = [cond.parsed for cond in rule.detection.parsed_condition]
        if not parsed:
            return True
        return not all(_requires_exact_channel(node, self.expected) for node in parsed)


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


# Elastic integrations 10d7615. Each schema has its own post-ingest field names.
# https://github.com/elastic/integrations/blob/10d7615/packages/windows/_dev/shared/ingest_pipeline/sysmon_operational.yml#L363-L393
# https://github.com/elastic/integrations/blob/10d7615/packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml#L4164-L4197
# https://github.com/elastic/integrations/blob/10d7615/packages/system/data_stream/security/fields/winlog.yml#L1101-L1153
TASK_COMMAND = "winlog.scheduled_task.actions.command"
_EVENT_CODES = {
    "process_access": {"10"},
    "windows_file_read": {"4663"},
    "windows_registry_value": {"4657"},
    "windows_task_change": {"4698", "4702"},
}


def _requires_event(node: Any, codes: set[str]) -> bool:
    """Every matching branch must require a positive EventID from this schema."""
    if isinstance(node, ConditionAND):
        return any(_requires_event(child, codes) for child in node.args)
    if isinstance(node, ConditionOR):
        return bool(node.args) and all(_requires_event(child, codes) for child in node.args)
    return (
        getattr(node, "field", None) == "EventID"
        and isinstance(getattr(node, "value", None), (SigmaString, SigmaNumber))
        and str(node.value) in codes
    )


def windows_event_schema(rule: Any) -> str | None:
    """Choose a field mapping by event code, even for selectors shared by several events."""
    from hecate_agent.core.sigma_predicates import detection_items
    from hecate_agent.core.sigma_semantics import WINDOWS_EVENT_FIELDS

    source = rule.logsource
    if source.product != "windows":
        return None
    items = list(detection_items(rule))
    fields = {item.field for item in items}
    sysmon = source.category == "process_access" or source.service == "sysmon"
    if sysmon or source.service == "security":
        conditions = rule.detection.parsed_condition
        for schema, codes in _EVENT_CODES.items():
            if sysmon != (schema == "process_access") or not fields <= set(WINDOWS_EVENT_FIELDS[schema]):
                continue
            if conditions and all(_requires_event(cond.parsed, codes) for cond in conditions):
                return schema
        if "ProcessName" in fields and any(
            item.field == "EventID" and any(str(value) == "4657" for value in item.value) for item in items
        ):
            raise ValueError("ProcessName stays in event_data for EventID 4657. Use a separate rule for this event.")
    if "TaskExecCommand" in fields:
        raise ValueError("TaskExecCommand requires Windows Security EventID 4698 or 4702 on every branch")
    return None


class _WindowsEventValues(_EcsStringValues):
    def apply_value(self, field: str | None, val: SigmaType) -> Any:
        # Security's standard pipeline decodes hexadecimal ProcessId into a long.
        if field == "process.pid" and isinstance(val, SigmaString):
            raw = str(val)
            if re.fullmatch(r"0[xX][0-9a-fA-F]+", raw):
                return SigmaNumber(int(raw, 16))
            if not raw.isdecimal():
                raise ValueError("process.pid requires a numeric process ID")
            return SigmaNumber(raw)
        return super().apply_value(field, val)


def windows_event_pipeline(schema: str) -> ProcessingPipeline:
    """Map only fields moved by this event's ingest pipeline. Preserve the target process."""
    from hecate_agent.core.sigma_semantics import WINDOWS_EVENT_FIELDS

    mapping = {key: f"winlog.event_data.{key}" for key in WINDOWS_EVENT_FIELDS[schema]}
    mapping.update(EventID="event.code", Channel="winlog.channel", Provider_Name="winlog.provider_name")
    channel = "Security"
    if schema == "process_access":
        channel = "Microsoft-Windows-Sysmon/Operational"
        mapping.update(SourceImage="process.executable", SourceProcessId="process.pid", SourceProcessGUID="process.entity_id")
    elif schema == "windows_file_read":
        # 4657 is absent from the standard pipeline's process rename list.
        mapping.update(ProcessName="process.executable", ProcessId="process.pid")
    elif schema == "windows_task_change":
        # Exec actions form an array of ordinary objects. The command leaf is a wildcard field.
        mapping["TaskExecCommand"] = TASK_COMMAND
    return ProcessingPipeline(
        items=[
            ProcessingItem(
                rule_conditions=[_RuleMissingChannelCondition(channel)],
                transformation=AddConditionTransformation({"winlog.channel": channel}),
            ),
            ProcessingItem(transformation=FieldMappingTransformation(mapping)),
            ProcessingItem(transformation=_WindowsEventValues(target_type="str")),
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
        elif (
            isinstance(item.transformation, AddConditionTransformation)
            and list(item.transformation.conditions) == ["winlog.channel"]
            and isinstance(item.transformation.conditions["winlog.channel"], str)
            and item.rule_condition_linking is all
            and not item.rule_condition_negation
            and not item.rule_condition_expression
        ):
            channel = item.transformation.conditions["winlog.channel"]
            item.rule_conditions = [*item.rule_conditions, _RuleMissingChannelCondition(channel)]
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
                    field_name_conditions=[IncludeFieldCondition(fields=["QueryResults"])],
                    transformation=_WindowsDnsAnswerIp(),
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
    cat = (category or "").lower()
    prod = (product or "").lower()
    svc = (service or "").lower()
    if cat not in ("cloud_audit", "identity_audit"):
        return ()
    datasets = {
        "aws": ["aws.cloudtrail"],
        "azure": ["azure.auditlogs"] if cat == "identity_audit" else ["azure.auditlogs", "azure.activitylogs"],
        "m365": ["o365.audit"],
    }
    if cat == "identity_audit":
        del datasets["aws"]
    if prod:
        aliases = {"office365": "m365", "o365": "m365", "azuread": "azure", "entra": "azure"}
        supported = datasets.get(aliases.get(prod, prod), [])
    else:
        supported = [name for group in datasets.values() for name in group]
    if svc:
        supported = [name for name in supported if svc in (name, name.split(".")[-1])]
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
