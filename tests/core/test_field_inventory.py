"""Unit tests for field inventory provenance marking and Elastic mapping draft builds."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from hecate_agent.core.behavior_composition import Inventory, Stream
from hecate_agent.core.field_inventory import (
    FIELD_INVENTORY_SCHEMA_VERSION,
    INVENTORY_STATUSES,
    FieldEntry,
    FieldInventory,
    build_draft_inventory_from_elastic_mapping,
    field_inventory_from_dict,
    from_behavior_inventory,
    load_field_inventory,
    validate_inventory_status,
)
from hecate_agent.core.native_fields import UnmappedFields, require_native_fields

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "example_elastic_mapping.json"


def _minimal_inventory_dict(**overrides):
    data = {
        "schema_version": FIELD_INVENTORY_SCHEMA_VERSION,
        "status": "declared",
        "draft": False,
        "source": "manual-test",
        "source_sha256": None,
        "indices": [],
        "datasets": ["endpoint.events"],
        "notes": None,
        "fields": {
            "@timestamp": {"type": "date", "searchable": True, "indexed": True, "enabled": True},
            "process.name": {"type": "keyword", "searchable": True, "indexed": True, "enabled": True},
        },
    }
    data.update(overrides)
    return data


def _behavior_inventory(environment="declared"):
    return Inventory(
        schema_version="hecate.telemetry.v1",
        environment=environment,
        streams=[
            Stream(
                dataset="archive.records",
                families=["other"],
                scope="organization.id",
                principal="analyst.key",
                operation_field="archive.op",
                fields={
                    "@timestamp": "date",
                    "organization.id": "keyword",
                    "analyst.key": "keyword",
                    "archive.op": "keyword",
                    "event.dataset": "keyword",
                    "asset.class": "keyword",
                },
                operations={"freeze": ["froze"]},
                dimensions={"asset.class": {"ledger": ["ledger"]}},
            )
        ],
    )


@pytest.mark.parametrize("status", INVENTORY_STATUSES)
def test_all_three_statuses_round_trip(status, tmp_path):
    inv = field_inventory_from_dict(_minimal_inventory_dict(status=status))
    assert inv.status == status
    out_path = inv.write_json(tmp_path / f"{status}.json")
    reloaded = load_field_inventory(out_path)
    assert reloaded == inv
    assert reloaded.status == status


@pytest.mark.parametrize(
    "bad_status",
    [None, "", " ", "Declared", " verified ", "live", "production", "unknown", True, 1],
)
def test_reject_invalid_status(bad_status):
    with pytest.raises(ValueError, match="Invalid inventory status"):
        validate_inventory_status(bad_status)
    with pytest.raises(ValueError, match="Invalid inventory status"):
        field_inventory_from_dict(_minimal_inventory_dict(status=bad_status))


def test_reject_missing_status_and_extra_keys():
    missing = _minimal_inventory_dict()
    del missing["status"]
    with pytest.raises(ValueError, match="missing required key 'status'"):
        field_inventory_from_dict(missing)

    with pytest.raises(ValueError, match="unknown keys"):
        field_inventory_from_dict(_minimal_inventory_dict(verified=True))

    missing_draft = _minimal_inventory_dict()
    del missing_draft["draft"]
    with pytest.raises(ValueError, match="missing required key 'draft'"):
        field_inventory_from_dict(missing_draft)


def test_reject_contradictory_field_flags_and_bad_sha256():
    with pytest.raises(ValueError, match="Disabled fields"):
        FieldEntry(type="object", enabled=False, indexed=True, searchable=False)
    with pytest.raises(ValueError, match="Disabled fields"):
        FieldEntry(type="object", enabled=False, indexed=False, searchable=True)
    with pytest.raises(ValueError, match="Unindexed fields"):
        FieldEntry(type="keyword", enabled=True, indexed=False, searchable=True)
    with pytest.raises(ValueError, match="source_sha256"):
        field_inventory_from_dict(_minimal_inventory_dict(source_sha256="NOT-A-SHA"))
    with pytest.raises(ValueError, match="non-empty"):
        field_inventory_from_dict(_minimal_inventory_dict(fields={}))


def test_reject_invalid_schema_version_and_non_object_file(tmp_path):
    with pytest.raises(ValueError, match="schema_version"):
        field_inventory_from_dict(_minimal_inventory_dict(schema_version="hecate.telemetry.v1"))
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_field_inventory(bad_file)


@pytest.mark.parametrize(
    ("shape_name", "payload", "expected_indices"),
    [
        (
            "mappings_root",
            {"mappings": {"properties": {"host": {"properties": {"name": {"type": "keyword"}}}}}},
            (),
        ),
        (
            "indexed_root",
            {"sample-idx": {"mappings": {"properties": {"host": {"properties": {"name": {"type": "keyword"}}}}}}},
            ("sample-idx",),
        ),
        (
            "properties_root",
            {"properties": {"host": {"properties": {"name": {"type": "keyword"}}}}},
            (),
        ),
    ],
)
def test_elastic_mapping_all_three_shapes_always_declared_draft(shape_name, payload, expected_indices):
    inv = build_draft_inventory_from_elastic_mapping(payload)
    assert inv.status == "declared", shape_name
    assert inv.draft is True
    assert inv.indices == expected_indices
    assert inv.fields["host.name"].type == "keyword"
    assert inv.queryable_fields() == frozenset({"host.name"})
    assert inv.source_sha256 is not None and len(inv.source_sha256) == 64


def test_elastic_mapping_nested_properties_and_multifields():
    mapping = {
        "mappings": {
            "properties": {
                "message": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256},
                        "raw_hidden": {"type": "keyword", "index": False},
                    },
                },
                "hidden_text": {
                    "type": "text",
                    "index": False,
                    "fields": {"keyword": {"type": "keyword"}},
                },
                "dns": {
                    "properties": {
                        "answers": {
                            "type": "nested",
                            "properties": {"data": {"type": "keyword"}},
                        }
                    }
                },
                "empty_obj": {"type": "object"},
                "docless": {"type": "keyword", "doc_values": False},
                "host": {"properties": {"hostname": {"type": "keyword"}}},
                "host_alias": {"type": "alias", "path": "host.hostname"},
            }
        }
    }
    inv = build_draft_inventory_from_elastic_mapping(mapping, index_name="ecs-sample")
    assert inv.status == "declared" and inv.draft is True
    assert inv.indices == ("ecs-sample",)

    assert inv.fields["message"].searchable is True
    assert "multi-fields: message.keyword, message.raw_hidden" in inv.fields["message"].notes
    assert inv.fields["message.keyword"].multi_field_of == "message"
    assert "ignore_above=256" in inv.fields["message.keyword"].notes
    assert inv.fields["message.raw_hidden"].searchable is False
    assert inv.fields["message.raw_hidden"].indexed is False

    assert inv.fields["hidden_text"].searchable is False
    assert inv.fields["hidden_text"].indexed is False
    assert inv.fields["hidden_text.keyword"].searchable is True

    assert "under nested object: dns.answers" in inv.fields["dns.answers.data"].notes
    assert inv.fields["empty_obj"].searchable is False
    assert inv.fields["docless"].searchable is True
    assert "doc_values: false" in inv.fields["docless"].notes
    assert inv.fields["host_alias"].notes == "alias for host.hostname"

    assert "message.raw_hidden" not in inv.queryable_fields()
    assert "hidden_text" not in inv.queryable_fields()
    assert "empty_obj" not in inv.queryable_fields()
    assert "hidden_text.keyword" in inv.queryable_fields()
    assert "dns.answers.data" in inv.queryable_fields()


def test_elastic_mapping_enabled_false_and_index_false():
    mapping = {
        "properties": {
            "raw_payload": {
                "type": "object",
                "enabled": False,
                "properties": {"secret_nested": {"type": "keyword"}},
                "fields": {"ignored_mf": {"type": "keyword"}},
            },
            "implicit_disabled": {"enabled": False},
            "unindexed_kw": {"type": "keyword", "index": False},
            "kept": {"type": "keyword"},
        }
    }
    inv = build_draft_inventory_from_elastic_mapping(mapping)
    assert inv.queryable_fields() == frozenset({"kept"})
    assert set(inv.non_searchable_fields()) == {"raw_payload", "implicit_disabled", "unindexed_kw"}
    assert "raw_payload.secret_nested" not in inv.fields
    assert "raw_payload.ignored_mf" not in inv.fields
    assert inv.fields["raw_payload"].enabled is False
    assert "nested properties ignored (1)" in inv.fields["raw_payload"].notes
    assert "multi-fields ignored (1)" in inv.fields["raw_payload"].notes
    assert inv.fields["implicit_disabled"].type == "object"
    assert inv.fields["implicit_disabled"].enabled is False
    assert inv.fields["unindexed_kw"].enabled is True
    assert inv.fields["unindexed_kw"].indexed is False
    assert inv.fields["unindexed_kw"].searchable is False


def test_elastic_mapping_multiple_indices_require_explicit_selection():
    multi = {
        "logs-a": {"mappings": {"properties": {"a": {"type": "keyword"}}}},
        "logs-b": {"mappings": {"properties": {"b": {"type": "long"}}}},
    }
    with pytest.raises(ValueError, match="multiple indices"):
        build_draft_inventory_from_elastic_mapping(multi)
    with pytest.raises(ValueError, match="not found"):
        build_draft_inventory_from_elastic_mapping(multi, index_name="logs-c")
    selected = build_draft_inventory_from_elastic_mapping(multi, index_name="logs-b")
    assert selected.indices == ("logs-b",)
    assert selected.queryable_fields() == frozenset({"b"})
    assert selected.fields["b"].type == "long"
    assert selected.status == "declared" and selected.draft is True


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        b"",
        b"{not json",
        "{not json",
        b'{"properties": {"a": {"type": "keyword"}}, "x": NaN}',
        b"[]",
        b"{}",
        {},
        {"mappings": {}},
        {"mappings": {"properties": {}}},
        {"mappings": {"properties": "bad"}},
        {"properties": {}},
        {"properties": {"a": "keyword"}},
        {"properties": {"a": {}}},
        {"properties": {"a": {"type": "keyword", "index": "false"}}},
        {"properties": {"a": {"enabled": "false"}}},
        {"properties": {"a": {"type": "text", "fields": ["bad"]}}},
        {"properties": {"a": {"type": "text", "fields": {"k": "keyword"}}}},
        {"properties": {"a": {"type": "text", "fields": {"k.sub": {"type": "keyword"}}}}},
        {"properties": {"a": {"type": "text", "fields": {"k": {"type": "keyword", "properties": {}}}}}},
        {"properties": {"a": {"type": "flattened", "properties": {"b": {"type": "keyword"}}}}},
        {"properties": {"a": {"type": "alias"}}},
        {"properties": {"a": {"properties": {"b": {"type": "keyword"}}}, "a.b": {"type": "text"}}},
        {"properties": {"a": {"type": "keyword"}}, "mappings": {"properties": {"b": {"type": "keyword"}}}},
        {"idx": {"bad": True}},
        123,
    ],
)
def test_elastic_mapping_rejects_malformed_inputs(bad_input):
    with pytest.raises(ValueError):
        build_draft_inventory_from_elastic_mapping(bad_input)


def test_elastic_mapping_missing_file_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        build_draft_inventory_from_elastic_mapping(str(tmp_path / "does-not-exist.json"))
    with pytest.raises(FileNotFoundError):
        build_draft_inventory_from_elastic_mapping(tmp_path / "does-not-exist.json")


def test_elastic_mapping_preserves_raw_file_sha256_and_bytes_sha256(tmp_path):
    raw_bytes = FIXTURE_PATH.read_bytes()
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    from_path = build_draft_inventory_from_elastic_mapping(FIXTURE_PATH)
    from_str_path = build_draft_inventory_from_elastic_mapping(str(FIXTURE_PATH))
    from_bytes = build_draft_inventory_from_elastic_mapping(raw_bytes)
    from_json_str = build_draft_inventory_from_elastic_mapping(raw_bytes.decode("utf-8"))

    assert from_path.source_sha256 == expected_sha
    assert from_str_path.source_sha256 == expected_sha
    assert from_bytes.source_sha256 == expected_sha
    assert from_json_str.source_sha256 == expected_sha
    assert from_path.source == str(FIXTURE_PATH)

    reformatted = tmp_path / "reformatted.json"
    reformatted.write_text(json.dumps(json.loads(raw_bytes), separators=(",", ":")), encoding="utf-8")
    assert build_draft_inventory_from_elastic_mapping(reformatted).source_sha256 != expected_sha


def test_build_draft_inventory_does_not_accept_status_or_draft_overrides():
    with pytest.raises(TypeError):
        build_draft_inventory_from_elastic_mapping({"properties": {"a": {"type": "keyword"}}}, status="verified")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        build_draft_inventory_from_elastic_mapping({"properties": {"a": {"type": "keyword"}}}, draft=False)  # type: ignore[call-arg]


def test_behavior_inventory_compatibility_and_no_auto_upgrade():
    declared = _behavior_inventory("declared")
    synthetic = _behavior_inventory("synthetic")

    projected_declared = from_behavior_inventory(declared)
    projected_synthetic = from_behavior_inventory(synthetic)
    assert projected_declared.status == "declared" and projected_declared.draft is False
    assert projected_synthetic.status == "synthetic" and projected_synthetic.draft is False
    assert projected_declared.datasets == ("archive.records",)
    assert "asset.class" in projected_declared.queryable_fields()

    # hecate.telemetry.v1 remains strict and rejects "verified".
    with pytest.raises(ValidationError):
        _behavior_inventory("verified")


def test_behavior_inventory_conflicting_field_types_rejected():
    inv = _behavior_inventory("declared")
    other = inv.streams[0].model_copy(
        update={
            "dataset": "archive.other",
            "fields": {**inv.streams[0].fields, "asset.class": "text"},
        }
    )
    inv.streams.append(other)
    with pytest.raises(ValueError, match="Conflicting field types"):
        from_behavior_inventory(inv)


def test_end_to_end_fixture_draft_inventory_and_native_fields_compatibility(tmp_path):
    draft = build_draft_inventory_from_elastic_mapping(FIXTURE_PATH, datasets=("endpoint.events",))
    assert draft.status == "declared"
    assert draft.draft is True
    assert draft.indices == ("example-fictional-telemetry-2026.01",)
    assert draft.datasets == ("endpoint.events",)
    assert draft.source_sha256 == hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    queryable = draft.queryable_fields()
    non_searchable = draft.non_searchable_fields()

    # Realistic endpoint / network / dns / auth / M365-like fields flattened cleanly
    for field_name in (
        "@timestamp",
        "process.command_line",
        "process.command_line.keyword",
        "process.parent.name",
        "file.hash.sha256",
        "source.ip",
        "destination.port",
        "dns.question.name",
        "dns.answers.data",
        "winlog.event_data.TargetUserName",
        "o365.audit.Operation",
        "host.alias_name",
        "message.keyword",
    ):
        assert field_name in queryable

    # Disabled / unindexed fields remain visible but excluded from queryable_fields()
    assert set(non_searchable) == {
        "message.unindexed_copy",
        "o365.audit.Parameters",
        "winlog.event_data.raw_blob",
    }
    assert "o365.audit.Parameters.IgnoredSample" not in draft.fields

    # Queryable declared fields can be passed cleanly into require_native_fields()
    require_native_fields("elastic_eql", "authentication", "windows", ["o365.audit.Operation"], declared=queryable)
    with pytest.raises(UnmappedFields):
        require_native_fields(
            "elastic_eql",
            "authentication",
            "windows",
            ["winlog.event_data.raw_blob"],
            declared=queryable,
        )

    # Full JSON persistence round-trip
    out = draft.write_json(tmp_path / "draft_inventory.json")
    loaded = load_field_inventory(out)
    assert loaded == draft
    assert isinstance(loaded, FieldInventory)
