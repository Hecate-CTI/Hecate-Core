"""Field inventories with explicit provenance status and Elastic mapping drafts.

Every inventory records whether its fields are ``"synthetic"``, ``"declared"``,
or ``"verified"``. Status is validated strictly and is never defaulted or
upgraded automatically: a saved Elastic mapping proves only what an index
schema declares, so inventories built from mappings are always
``status="declared"`` and ``draft=True``.

Design note on ``hecate.telemetry.v1`` (``behavior_composition.Inventory``):
``behavior_composition.Inventory`` stays unchanged and keeps
``environment: Literal["synthetic", "declared"]`` for backwards compatibility
with existing strict tests and because ``hecate.telemetry.v1`` carries no
verification evidence that could justify marking a stream vocabulary
``"verified"``. Use :func:`from_behavior_inventory` to project it into a
:class:`FieldInventory` without changing its provenance status.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

from hecate_agent.core.atomic_write import atomic_write_text

FIELD_INVENTORY_SCHEMA_VERSION = "hecate.field_inventory.v1"
InventoryStatus = Literal["synthetic", "declared", "verified"]
INVENTORY_STATUSES: tuple[InventoryStatus, ...] = ("synthetic", "declared", "verified")

_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_INVENTORY_KEYS = frozenset(
    {"schema_version", "status", "draft", "source", "source_sha256", "indices", "datasets", "notes", "fields"}
)
_FIELD_ENTRY_KEYS = frozenset({"type", "searchable", "indexed", "enabled", "multi_field_of", "notes"})
_DEFAULT_MAPPING_DRAFT_NOTE = (
    "Draft field inventory built from a saved Elastic mapping. "
    "A mapping declares schema only and does not verify that live events populate these fields."
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON constant {token!r}")


def _loads_strict_json(raw: bytes, *, context: str) -> Any:
    if not raw or not raw.strip():
        raise ValueError(f"{context} is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{context} is not valid UTF-8: {exc}") from exc
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid {context} JSON: {exc}") from exc


def _require_non_empty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty string without surrounding whitespace")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be a boolean")
    return value


def _require_unique_str_tuple(values: Any, label: str) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        raise ValueError(f"{label} must be a list or tuple of strings")
    items = tuple(_require_non_empty_str(item, f"{label} entry") for item in values)
    if len(items) != len(set(items)):
        raise ValueError(f"{label} entries must be unique")
    return items


def validate_inventory_status(status: Any) -> InventoryStatus:
    """Validate an inventory provenance status without defaulting or upgrading."""
    if not isinstance(status, str) or status not in INVENTORY_STATUSES:
        allowed = ", ".join(INVENTORY_STATUSES)
        raise ValueError(f"Invalid inventory status {status!r}; expected one of: {allowed}")
    return status


@dataclass(frozen=True)
class FieldEntry:
    """One field recorded in a :class:`FieldInventory`."""

    type: str
    searchable: bool = True
    indexed: bool = True
    enabled: bool = True
    multi_field_of: str | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.type, "Field type")
        _require_bool(self.searchable, "Field searchable flag")
        _require_bool(self.indexed, "Field indexed flag")
        _require_bool(self.enabled, "Field enabled flag")
        if self.multi_field_of is not None:
            _require_non_empty_str(self.multi_field_of, "Field multi_field_of")
        if not isinstance(self.notes, str):
            raise ValueError("Field notes must be a string")
        if not self.enabled and (self.indexed or self.searchable):
            raise ValueError("Disabled fields (enabled=False) cannot be marked indexed or searchable")
        if not self.indexed and self.searchable:
            raise ValueError("Unindexed fields (indexed=False) cannot be marked searchable")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this field entry."""
        data: dict[str, Any] = {
            "type": self.type,
            "searchable": self.searchable,
            "indexed": self.indexed,
            "enabled": self.enabled,
        }
        if self.multi_field_of is not None:
            data["multi_field_of"] = self.multi_field_of
        if self.notes:
            data["notes"] = self.notes
        return data

    @classmethod
    def from_dict(cls, data: Any, *, field_name: str = "<field>") -> FieldEntry:
        """Strictly parse a serialized field entry."""
        if not isinstance(data, dict):
            raise ValueError(f"Field entry {field_name!r} must be an object")
        extra = set(data) - _FIELD_ENTRY_KEYS
        if extra:
            raise ValueError(f"Field entry {field_name!r} has unknown keys: {', '.join(sorted(extra))}")
        for key in ("type", "searchable", "indexed", "enabled"):
            if key not in data:
                raise ValueError(f"Field entry {field_name!r} is missing required key {key!r}")
        return cls(
            type=data["type"],
            searchable=data["searchable"],
            indexed=data["indexed"],
            enabled=data["enabled"],
            multi_field_of=data.get("multi_field_of"),
            notes=data.get("notes", ""),
        )


@dataclass(frozen=True)
class FieldInventory:
    """Field inventory with explicit provenance status and source digest metadata."""

    schema_version: str
    status: InventoryStatus
    fields: dict[str, FieldEntry]
    draft: bool = False
    source: str | None = None
    source_sha256: str | None = None
    indices: tuple[str, ...] = ()
    datasets: tuple[str, ...] = ()
    notes: str | None = None

    def __post_init__(self) -> None:
        if self.schema_version != FIELD_INVENTORY_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported field inventory schema_version {self.schema_version!r}; "
                f"expected {FIELD_INVENTORY_SCHEMA_VERSION!r}"
            )
        validate_inventory_status(self.status)
        _require_bool(self.draft, "draft")
        if self.source is not None:
            _require_non_empty_str(self.source, "source")
        if self.source_sha256 is not None:
            if not isinstance(self.source_sha256, str) or not _HEX_SHA256_RE.fullmatch(self.source_sha256):
                raise ValueError("source_sha256 must be a 64-character lowercase hex SHA-256 digest")
        if not isinstance(self.indices, tuple):
            raise ValueError("indices must be a tuple of strings")
        object.__setattr__(self, "indices", _require_unique_str_tuple(self.indices, "indices"))
        if not isinstance(self.datasets, tuple):
            raise ValueError("datasets must be a tuple of strings")
        object.__setattr__(self, "datasets", _require_unique_str_tuple(self.datasets, "datasets"))
        if self.notes is not None and not isinstance(self.notes, str):
            raise ValueError("notes must be a string or None")
        if not isinstance(self.fields, dict) or not self.fields:
            raise ValueError("fields must be a non-empty dictionary")
        normalized: dict[str, FieldEntry] = {}
        for name, entry in self.fields.items():
            _require_non_empty_str(name, "Field name")
            if not isinstance(entry, FieldEntry):
                raise ValueError(f"Field {name!r} must map to a FieldEntry")
            normalized[name] = entry
        object.__setattr__(self, "fields", dict(sorted(normalized.items())))

    def queryable_fields(self) -> frozenset[str]:
        """Return field names marked enabled, indexed, and searchable."""
        return frozenset(name for name, entry in self.fields.items() if entry.enabled and entry.indexed and entry.searchable)

    def non_searchable_fields(self) -> dict[str, FieldEntry]:
        """Return recorded fields that are disabled, unindexed, or otherwise not searchable."""
        return {
            name: entry for name, entry in self.fields.items() if not (entry.enabled and entry.indexed and entry.searchable)
        }

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic, JSON-serializable dictionary."""
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "draft": self.draft,
            "source": self.source,
            "source_sha256": self.source_sha256,
            "indices": list(self.indices),
            "datasets": list(self.datasets),
            "notes": self.notes,
            "fields": {name: entry.to_dict() for name, entry in sorted(self.fields.items())},
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Serialize the inventory to formatted UTF-8 JSON."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"

    def write_json(self, path: str | os.PathLike[str]) -> Path:
        """Atomically write the inventory JSON to ``path``."""
        target = Path(path)
        atomic_write_text(target, self.to_json())
        return target


def field_inventory_from_dict(data: Any) -> FieldInventory:
    """Strictly parse a ``hecate.field_inventory.v1`` mapping."""
    if not isinstance(data, dict):
        raise ValueError("Field inventory must be a JSON object")
    extra = set(data) - _INVENTORY_KEYS
    if extra:
        raise ValueError(f"Field inventory has unknown keys: {', '.join(sorted(extra))}")
    for required in ("schema_version", "status", "draft", "fields"):
        if required not in data:
            raise ValueError(f"Field inventory is missing required key {required!r}")
    raw_fields = data["fields"]
    if not isinstance(raw_fields, dict) or not raw_fields:
        raise ValueError("Field inventory 'fields' must be a non-empty object")
    parsed_fields = {
        _require_non_empty_str(name, "Field name"): FieldEntry.from_dict(entry, field_name=name)
        for name, entry in raw_fields.items()
    }
    raw_indices = data.get("indices", [])
    raw_datasets = data.get("datasets", [])
    return FieldInventory(
        schema_version=data["schema_version"],
        status=validate_inventory_status(data["status"]),
        draft=data["draft"],
        source=data.get("source"),
        source_sha256=data.get("source_sha256"),
        indices=_require_unique_str_tuple(raw_indices, "indices"),
        datasets=_require_unique_str_tuple(raw_datasets, "datasets"),
        notes=data.get("notes"),
        fields=parsed_fields,
    )


def load_field_inventory(path: str | os.PathLike[str]) -> FieldInventory:
    """Load and strictly validate a ``hecate.field_inventory.v1`` JSON file."""
    raw = Path(path).read_bytes()
    return field_inventory_from_dict(_loads_strict_json(raw, context="field inventory"))


def from_behavior_inventory(inventory: Any, *, source: str | None = None, notes: str | None = None) -> FieldInventory:
    """Project a ``hecate.telemetry.v1`` inventory into a :class:`FieldInventory`.

    Preserves the source object's ``"synthetic"`` or ``"declared"`` status and
    never upgrades it to ``"verified"``.
    """
    schema_version = getattr(inventory, "schema_version", None)
    if schema_version != "hecate.telemetry.v1":
        raise ValueError(f"Expected hecate.telemetry.v1 inventory, got {schema_version!r}")
    environment = getattr(inventory, "environment", None)
    if not isinstance(environment, str) or environment not in ("synthetic", "declared"):
        raise ValueError(f"Invalid hecate.telemetry.v1 environment {environment!r}; expected 'synthetic' or 'declared'")
    streams = getattr(inventory, "streams", None)
    if not isinstance(streams, Sequence) or isinstance(streams, (str, bytes)) or not streams:
        raise ValueError("hecate.telemetry.v1 inventory must contain at least one stream")
    datasets: list[str] = []
    fields: dict[str, FieldEntry] = {}
    for stream in streams:
        dataset = _require_non_empty_str(getattr(stream, "dataset", None), "Stream dataset")
        datasets.append(dataset)
        stream_fields = getattr(stream, "fields", None)
        if not isinstance(stream_fields, Mapping):
            raise ValueError(f"Stream {dataset!r} fields must be a mapping")
        for field_name, field_type in stream_fields.items():
            name = _require_non_empty_str(field_name, "Field name")
            ftype = _require_non_empty_str(field_type, f"Field type for {name!r}")
            existing = fields.get(name)
            if existing is not None and existing.type != ftype:
                raise ValueError(f"Conflicting field types for {name!r}: {existing.type!r} vs {ftype!r}")
            fields[name] = FieldEntry(type=ftype, notes=f"from hecate.telemetry.v1 stream {dataset}")
    return FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status=cast(InventoryStatus, environment),
        draft=False,
        source=source,
        datasets=tuple(dict.fromkeys(datasets)),
        notes=notes,
        fields=fields,
    )


def _read_mapping_input(
    path_or_data: str | os.PathLike[str] | Mapping[str, Any] | bytes,
    source: str | None,
) -> tuple[Any, str, str]:
    """Return ``(parsed_json, source_label, sha256_hex)`` for an Elastic mapping input."""
    if isinstance(path_or_data, os.PathLike):
        path = Path(path_or_data)
        raw = path.read_bytes()
        return _loads_strict_json(raw, context="Elastic mapping"), source or str(path), hashlib.sha256(raw).hexdigest()
    if isinstance(path_or_data, bytes):
        return (
            _loads_strict_json(path_or_data, context="Elastic mapping"),
            source or "<bytes>",
            hashlib.sha256(path_or_data).hexdigest(),
        )
    if isinstance(path_or_data, Mapping):
        plain = dict(path_or_data)
        try:
            canonical = json.dumps(plain, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
                "utf-8"
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Elastic mapping object is not valid JSON: {exc}") from exc
        return plain, source or "<mapping>", hashlib.sha256(canonical).hexdigest()
    if isinstance(path_or_data, str):
        if not path_or_data.strip():
            raise ValueError("Elastic mapping input is empty")
        if "\n" not in path_or_data and "\r" not in path_or_data and "\x00" not in path_or_data:
            candidate = Path(path_or_data)
            try:
                is_existing = candidate.exists()
            except OSError:
                is_existing = False
            if is_existing:
                raw = candidate.read_bytes()
                return (
                    _loads_strict_json(raw, context="Elastic mapping"),
                    source or str(candidate),
                    hashlib.sha256(raw).hexdigest(),
                )
        if path_or_data.lstrip().startswith(("{", "[")):
            raw = path_or_data.encode("utf-8")
            return _loads_strict_json(raw, context="Elastic mapping"), source or "<json>", hashlib.sha256(raw).hexdigest()
        raise FileNotFoundError(f"Elastic mapping file not found: {path_or_data}")
    raise ValueError("Elastic mapping input must be a file path, bytes, JSON string, or mapping object")


def _extract_properties(doc: Any, index_name: str | None) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Extract ``(properties_dict, index_names)`` from the 3 supported Elastic mapping shapes."""
    if not isinstance(doc, dict):
        raise ValueError("Elastic mapping JSON must be an object")
    if not doc:
        raise ValueError("Elastic mapping JSON is empty")
    if index_name is not None:
        _require_non_empty_str(index_name, "index_name")

    if "properties" in doc:
        other_indices = [
            key for key, value in doc.items() if key != "properties" and isinstance(value, dict) and "mappings" in value
        ]
        if "mappings" in doc or other_indices:
            raise ValueError("Ambiguous Elastic mapping JSON: top-level 'properties' cannot be combined with 'mappings'")
        props = doc["properties"]
        if not isinstance(props, dict) or not props:
            raise ValueError("Elastic mapping 'properties' must be a non-empty object")
        return props, (index_name,) if index_name is not None else ()

    if "mappings" in doc:
        other_indices = [
            key for key, value in doc.items() if key != "mappings" and isinstance(value, dict) and "mappings" in value
        ]
        if other_indices:
            raise ValueError("Ambiguous Elastic mapping JSON: top-level 'mappings' cannot be combined with indexed mappings")
        mappings = doc["mappings"]
        if not isinstance(mappings, dict):
            raise ValueError("Elastic mapping 'mappings' must be an object")
        props = mappings.get("properties")
        if not isinstance(props, dict) or not props:
            raise ValueError("Elastic mapping 'mappings.properties' must be a non-empty object")
        return props, (index_name,) if index_name is not None else ()

    if index_name is not None:
        if index_name not in doc:
            available = ", ".join(sorted(str(k) for k in doc))
            raise ValueError(f"Index {index_name!r} not found in Elastic mapping JSON (available: {available})")
        selected_name = index_name
    elif len(doc) > 1:
        available = ", ".join(sorted(str(k) for k in doc))
        raise ValueError(f"Elastic mapping JSON contains multiple indices ({available}); specify index_name explicitly")
    else:
        selected_name = _require_non_empty_str(next(iter(doc)), "Index name")

    index_body = doc[selected_name]
    if not isinstance(index_body, dict) or not isinstance(index_body.get("mappings"), dict):
        raise ValueError("Elastic mapping JSON does not contain a 'mappings.properties' or top-level 'properties' object")
    props = index_body["mappings"].get("properties")
    if not isinstance(props, dict) or not props:
        raise ValueError(f"Elastic mapping for index {selected_name!r} must contain a non-empty 'mappings.properties' object")
    return props, (selected_name,)


def _record_field(out: dict[str, FieldEntry], path: str, entry: FieldEntry) -> None:
    if path in out:
        raise ValueError(f"Conflicting duplicate field definition for {path!r}")
    out[path] = entry


def _option_notes(raw_def: dict[str, Any], nested_ancestors: tuple[str, ...]) -> list[str]:
    notes: list[str] = []
    if raw_def.get("doc_values") is False:
        notes.append("doc_values: false")
    ignore_above = raw_def.get("ignore_above")
    if isinstance(ignore_above, int) and not isinstance(ignore_above, bool):
        notes.append(f"ignore_above={ignore_above}")
    if nested_ancestors:
        notes.append(f"under nested object: {', '.join(nested_ancestors)}")
    return notes


def _flatten_multi_fields(
    parent_path: str,
    raw_fields: Any,
    nested_ancestors: tuple[str, ...],
    out: dict[str, FieldEntry],
) -> list[str]:
    if not isinstance(raw_fields, dict):
        raise ValueError(f"Field {parent_path!r} 'fields' must be an object")
    names: list[str] = []
    for sub_name, sub_def in raw_fields.items():
        _require_non_empty_str(sub_name, f"Multi-field name under {parent_path!r}")
        if "." in sub_name:
            raise ValueError(f"Multi-field name {sub_name!r} under {parent_path!r} must not contain '.'")
        if not isinstance(sub_def, dict):
            raise ValueError(f"Multi-field definition for '{parent_path}.{sub_name}' must be an object")
        sub_path = f"{parent_path}.{sub_name}"
        if "properties" in sub_def or "fields" in sub_def:
            raise ValueError(f"Multi-field {sub_path!r} cannot declare nested 'properties' or 'fields'")
        sub_enabled = _require_bool(sub_def["enabled"], f"{sub_path}.enabled") if "enabled" in sub_def else True
        sub_index = _require_bool(sub_def["index"], f"{sub_path}.index") if "index" in sub_def else True
        if "type" in sub_def:
            sub_type = _require_non_empty_str(sub_def["type"], f"Field type for {sub_path!r}")
        elif not sub_enabled:
            sub_type = "object"
        else:
            raise ValueError(f"Field {sub_path!r} is missing 'type'")
        note_parts = [f"multi-field of {parent_path}"]
        if not sub_enabled:
            note_parts.append("enabled: false (not parsed, indexed, or searchable)")
            sub_indexed = False
            sub_searchable = False
        elif not sub_index:
            note_parts.append("index: false (not indexed or searchable)")
            sub_indexed = False
            sub_searchable = False
        else:
            sub_indexed = True
            sub_searchable = True
        note_parts.extend(_option_notes(sub_def, nested_ancestors))
        _record_field(
            out,
            sub_path,
            FieldEntry(
                type=sub_type,
                searchable=sub_searchable,
                indexed=sub_indexed,
                enabled=sub_enabled,
                multi_field_of=parent_path,
                notes="; ".join(note_parts),
            ),
        )
        names.append(sub_path)
    return names


def _flatten_properties(
    properties: dict[str, Any],
    *,
    prefix: str = "",
    nested_ancestors: tuple[str, ...] = (),
    out: dict[str, FieldEntry],
) -> None:
    for name, raw_def in properties.items():
        _require_non_empty_str(name, "Property name")
        path = f"{prefix}.{name}" if prefix else name
        if not isinstance(raw_def, dict):
            raise ValueError(f"Field definition for {path!r} must be an object")
        enabled = _require_bool(raw_def["enabled"], f"{path}.enabled") if "enabled" in raw_def else True
        index_flag = _require_bool(raw_def["index"], f"{path}.index") if "index" in raw_def else True
        raw_type = _require_non_empty_str(raw_def["type"], f"Field type for {path!r}") if "type" in raw_def else None

        if not enabled:
            note_parts = ["enabled: false (not parsed, indexed, or searchable)"]
            if nested_ancestors:
                note_parts.append(f"under nested object: {', '.join(nested_ancestors)}")
            child_props = raw_def.get("properties")
            if isinstance(child_props, dict) and child_props:
                note_parts.append(f"nested properties ignored ({len(child_props)})")
            elif child_props is not None and not isinstance(child_props, dict):
                raise ValueError(f"Field {path!r} 'properties' must be an object")
            child_fields = raw_def.get("fields")
            if isinstance(child_fields, dict) and child_fields:
                note_parts.append(f"multi-fields ignored ({len(child_fields)})")
            elif child_fields is not None and not isinstance(child_fields, dict):
                raise ValueError(f"Field {path!r} 'fields' must be an object")
            _record_field(
                out,
                path,
                FieldEntry(
                    type=raw_type or "object",
                    searchable=False,
                    indexed=False,
                    enabled=False,
                    notes="; ".join(note_parts),
                ),
            )
            continue

        if "properties" in raw_def:
            child_props = raw_def["properties"]
            if not isinstance(child_props, dict):
                raise ValueError(f"Field {path!r} 'properties' must be an object")
            if raw_type not in (None, "object", "nested"):
                raise ValueError(f"Field {path!r} of type {raw_type!r} cannot have nested 'properties'")
            if child_props:
                ancestors = (*nested_ancestors, path) if raw_type == "nested" else nested_ancestors
                _flatten_properties(child_props, prefix=path, nested_ancestors=ancestors, out=out)
            else:
                container_type = raw_type or "object"
                note_parts = [f"{container_type} container without declared properties"]
                if nested_ancestors:
                    note_parts.append(f"under nested object: {', '.join(nested_ancestors)}")
                _record_field(
                    out,
                    path,
                    FieldEntry(
                        type=container_type,
                        searchable=False,
                        indexed=False,
                        enabled=True,
                        notes="; ".join(note_parts),
                    ),
                )
            continue

        if raw_type in ("object", "nested"):
            note_parts = [f"{raw_type} container without declared properties"]
            if nested_ancestors:
                note_parts.append(f"under nested object: {', '.join(nested_ancestors)}")
            _record_field(
                out,
                path,
                FieldEntry(
                    type=raw_type,
                    searchable=False,
                    indexed=False,
                    enabled=True,
                    notes="; ".join(note_parts),
                ),
            )
            continue

        if raw_type is None:
            raise ValueError(f"Field {path!r} is missing 'type'")

        note_parts = []
        if not index_flag:
            note_parts.append("index: false (not indexed or searchable)")
        if raw_type == "alias":
            alias_path = _require_non_empty_str(raw_def.get("path"), f"Alias target 'path' for {path!r}")
            note_parts.append(f"alias for {alias_path}")
        note_parts.extend(_option_notes(raw_def, nested_ancestors))
        if "fields" in raw_def:
            mf_names = _flatten_multi_fields(path, raw_def["fields"], nested_ancestors, out)
            if mf_names:
                note_parts.append(f"multi-fields: {', '.join(mf_names)}")
        _record_field(
            out,
            path,
            FieldEntry(
                type=raw_type,
                searchable=index_flag,
                indexed=index_flag,
                enabled=True,
                notes="; ".join(note_parts),
            ),
        )


def build_draft_inventory_from_elastic_mapping(
    path_or_data: str | os.PathLike[str] | Mapping[str, Any] | bytes,
    *,
    index_name: str | None = None,
    source: str | None = None,
    datasets: Sequence[str] = (),
    notes: str | None = None,
) -> FieldInventory:
    """Build a draft ``status="declared"`` field inventory from a saved Elastic mapping.

    Supports three common saved mapping JSON shapes:
    1. ``{"mappings": {"properties": {...}}}``
    2. ``{"<index-name>": {"mappings": {"properties": {...}}}}``
    3. ``{"properties": {...}}``

    Output is always ``status="declared"`` and ``draft=True``. A mapping file
    never establishes ``"verified"`` live telemetry availability.

    For file paths, ``bytes``, and raw JSON strings, ``source_sha256`` is the
    SHA-256 of the exact raw bytes. For already-parsed mapping objects, it is
    the SHA-256 of the canonical UTF-8 JSON encoding.
    """
    doc, source_label, digest = _read_mapping_input(path_or_data, source)
    props, indices = _extract_properties(doc, index_name)
    fields: dict[str, FieldEntry] = {}
    _flatten_properties(props, out=fields)
    if not fields:
        raise ValueError("Elastic mapping produced no field entries")
    return FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        source=source_label,
        source_sha256=digest,
        indices=indices,
        datasets=_require_unique_str_tuple(datasets, "datasets"),
        notes=_DEFAULT_MAPPING_DRAFT_NOTE if notes is None else notes,
        fields=fields,
    )
