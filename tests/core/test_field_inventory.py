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


# --- Phase 3.3: Verified promotion from sampled events & CLI ----------------


def test_promote_inventory_from_events_verifies_only_observed_queryable_fields(tmp_path: Path) -> None:
    from hecate_agent.core.field_inventory import promote_inventory_from_events

    draft = build_draft_inventory_from_elastic_mapping(FIXTURE_PATH)
    events: list[dict[str, object]] = [
        {
            "_index": "example-fictional-telemetry-2026.01",
            "_id": "1",
            "_source": {
                "@timestamp": "2026-12-30T10:00:00Z",
                "process": {"command_line": "whoami.exe", "pid": 0},
                "dns": {"answers": [{"data": "192.0.2.10"}, {"data": "192.0.2.11"}]},
                "winlog": {"event_data": {"raw_blob": "should-stay-non-searchable"}},
                "o365": {"audit": {"Operation": "FileDownloaded", "Parameters": {"IgnoredSample": "x"}}},
                "custom": {"unmapped": "extra"},
                "empty_str": "",
                "none_val": None,
            },
            "fields": {"process.command_line.keyword": ["whoami.exe"]},
        },
        {
            "@timestamp": "2026-12-30T10:01:00Z",
            "o365.audit.Operation": "UserLoggedIn",
            "destination.port": 0,
            "event": {"outcome": ""},
            "dns": {"answers": []},
        },
    ]

    report = promote_inventory_from_events(
        draft,
        events,
        source="fixture-events",
        min_observed=1,
        time_window_start="2026-12-30T10:00:00Z",
        time_window_end="2026-12-30T10:05:00Z",
    )
    verified = report.verified_inventory
    assert verified.status == "verified"
    assert verified.draft is False
    assert verified.source == "fixture-events"
    assert verified.source_sha256 is not None and len(verified.source_sha256) == 64
    assert report.parent_status == "declared"
    assert report.parent_source_sha256 == draft.source_sha256
    assert report.sample_count == 2
    assert report.observed_counts["dns.answers.data"] == 1  # counted once per event
    assert report.observed_counts["o365.audit.Operation"] == 2
    assert report.observed_counts["destination.port"] == 1  # 0 counts as populated
    assert report.observed_counts["process.pid"] == 1  # 0 counts as populated
    assert "event.outcome" not in report.observed_counts  # "" ignored
    assert "none_val" not in report.observed_counts

    # Observed queryable fields promoted (including explicit fields.keyword)
    assert set(report.promoted_fields) == {
        "@timestamp",
        "destination.port",
        "dns.answers.data",
        "o365.audit.Operation",
        "process.command_line",
        "process.command_line.keyword",
        "process.pid",
    }
    # Non-searchable and unmapped fields never promoted
    assert "winlog.event_data.raw_blob" not in verified.fields
    assert "o365.audit.Parameters" not in verified.fields
    assert "custom.unmapped" not in verified.fields
    assert "custom.unmapped" in report.unknown_event_fields
    assert "message.keyword" not in verified.fields  # multi-field not directly observed
    assert "message.keyword" in report.unobserved_declared_fields
    assert set(report.non_searchable_declared_fields) == {
        "message.unindexed_copy",
        "o365.audit.Parameters",
        "winlog.event_data.raw_blob",
    }
    assert verified.notes is not None and draft.source_sha256 is not None and draft.source_sha256 in verified.notes

    # Report JSON omits raw event values
    report_path = report.write_json(tmp_path / "report.json")
    report_text = report_path.read_text(encoding="utf-8")
    assert "whoami.exe" not in report_text
    assert "should-stay-non-searchable" not in report_text


def test_promote_inventory_validation_guards(tmp_path: Path) -> None:
    from hecate_agent.core.field_inventory import promote_inventory_from_events

    synthetic = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="synthetic",
        draft=False,
        fields={"@timestamp": FieldEntry(type="date")},
    )
    with pytest.raises(ValueError, match="synthetic"):
        promote_inventory_from_events(synthetic, [{"@timestamp": "2026-12-30T00:00:00Z"}])

    declared = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        fields={
            "@timestamp": FieldEntry(type="date"),
            "host.id": FieldEntry(type="keyword"),
        },
    )
    with pytest.raises(ValueError, match="empty"):
        promote_inventory_from_events(declared, [])
    with pytest.raises(ValueError, match="No queryable declared fields"):
        promote_inventory_from_events(declared, [{"other.field": "x"}])
    with pytest.raises(ValueError, match="at least 2"):
        promote_inventory_from_events(declared, [{"@timestamp": "2026-12-30T00:00:00Z"}], min_observed=2)
    with pytest.raises(ValueError, match="max_events"):
        promote_inventory_from_events(
            declared,
            [{"@timestamp": "1"}, {"@timestamp": "2"}],
            max_events=1,
        )
    with pytest.raises(ValueError, match="JSON object"):
        promote_inventory_from_events(declared, ["not-an-object"])  # type: ignore[list-item]
    with pytest.raises(ValueError, match="min_observed"):
        promote_inventory_from_events(declared, [{"@timestamp": "1"}], min_observed=0)
    with pytest.raises(ValueError, match="min_observed"):
        promote_inventory_from_events(declared, [{"@timestamp": "1"}], min_observed=True)

    # Raw NDJSON & Elasticsearch search response wrappers preserve exact file SHA-256
    ndjson_file = tmp_path / "events.ndjson"
    ndjson_raw = b'{"@timestamp":"2026-12-30T00:00:00Z","host":{"id":"h1"}}\n{"@timestamp":"2026-12-30T00:01:00Z"}\n'
    ndjson_file.write_bytes(ndjson_raw)
    rep_ndjson = promote_inventory_from_events(declared, ndjson_file, min_observed=2)
    assert rep_ndjson.sample_sha256 == hashlib.sha256(ndjson_raw).hexdigest()
    assert rep_ndjson.promoted_fields == ("@timestamp",)

    es_resp = json.dumps({"hits": {"hits": [{"_source": {"@timestamp": "2026-12-30T00:00:00Z"}}]}}).encode()
    rep_es = promote_inventory_from_events(declared, es_resp)
    assert rep_es.sample_sha256 == hashlib.sha256(es_resp).hexdigest()
    assert rep_es.promoted_fields == ("@timestamp",)

    # Re-promoting a verified inventory with min_observed=1 and boolean False works
    declared_bool = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        fields={"file.code_signature.signed": FieldEntry(type="boolean")},
    )
    rep_bool = promote_inventory_from_events(declared_bool, [{"file": {"code_signature": {"signed": False}}}])
    assert rep_bool.promoted_fields == ("file.code_signature.signed",)


def test_field_inventory_cli_workflow(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from hecate_agent.cli import cli

    runner = CliRunner()
    draft_path = tmp_path / "draft.json"
    verified_path = tmp_path / "verified.json"
    report_path = tmp_path / "promotion.json"
    events_path = tmp_path / "sample.json"
    events_path.write_text(
        json.dumps([{"@timestamp": "2026-12-30T10:00:00Z", "o365": {"audit": {"Operation": "MailItemsAccessed"}}}]),
        encoding="utf-8",
    )

    res_build = runner.invoke(
        cli,
        ["field-inventory", "from-elastic-mapping", str(FIXTURE_PATH), str(draft_path), "--dataset", "o365.audit"],
    )
    assert res_build.exit_code == 0, res_build.output
    assert "Wrote declared draft inventory" in res_build.output
    assert "66 queryable, 3 non-searchable" in res_build.output

    res_inspect = runner.invoke(cli, ["field-inventory", "inspect", str(draft_path)])
    assert res_inspect.exit_code == 0, res_inspect.output
    assert "status: declared" in res_inspect.output
    assert "draft: True" in res_inspect.output
    assert "datasets: o365.audit" in res_inspect.output

    res_verify = runner.invoke(
        cli,
        [
            "field-inventory",
            "verify",
            str(draft_path),
            str(events_path),
            str(verified_path),
            "--report",
            str(report_path),
        ],
    )
    assert res_verify.exit_code == 0, res_verify.output
    assert "Verified 2 field(s) from 1 event(s)" in res_verify.output
    loaded_verified = load_field_inventory(verified_path)
    assert loaded_verified.status == "verified"
    assert loaded_verified.draft is False
    assert set(loaded_verified.fields) == {"@timestamp", "o365.audit.Operation"}
    assert json.loads(report_path.read_text(encoding="utf-8"))["promoted_count"] == 2
