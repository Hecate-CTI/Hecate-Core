"""Composition uses event semantics and typed source fields, without a profile library."""

import pytest
from pydantic import ValidationError

from hecate_agent.core.behavior_composition import Inventory, Observation, compose
from hecate_agent.core.behavior_extraction import _passages, _verify


def inventory(**changes):
    stream = {
        "dataset": "archive.records",
        "families": ["other"],
        "scope": "organization.id",
        "principal": "analyst.key",
        "operation_field": "archive.op",
        "fields": {
            "@timestamp": "date",
            **dict.fromkeys(["organization.id", "analyst.key", "archive.op", "event.dataset", "asset.class"], "keyword"),
        },
        "operations": {"freeze": ["froze"], "relocate": ["moved"], "open": ["open"]},
        "dimensions": {"asset.class": {"volume": ["volume"], "ledger": ["ledger"]}},
        **changes,
    }
    return Inventory(schema_version="hecate.telemetry.v1", environment="declared", streams=[stream])


def event(text, action, target, subject="Alex", source="file1"):
    row = {"id": 1, "action": action, "object": target, "family": "other", "subject": subject, "platform": ""}
    verified, reason = _verify(row, {1: _passages(text)[0]})
    assert verified and not reason
    return Observation(source, verified)


def pair(join="then", end=" within 90 seconds", second="Alex"):
    text = f"Alex froze a ledger {join} moved a volume{end}."
    return [event(text, "froze", "a ledger"), event(text, "moved", "a volume", second)]


def test_new_operations_compose_across_dimensions_and_keep_independent_evidence():
    one, two = pair()
    repeated = Observation("file2", one.event)
    result = compose([two, one, repeated], inventory())
    assert len(result["candidates"]) == 3
    assert result["gaps"][0]["correlation"] == "requires_two_supported_steps"
    _, single, sequence = result["candidates"]
    assert len(single["evidence"]) == 2
    assert single["terms"] == [{"event.dataset": "archive.records", "archive.op": "freeze", "asset.class": "ledger"}]
    assert sequence["sigma"] is None and sequence["join_fields"] == ["organization.id", "analyst.key"]
    assert sequence["eql"].startswith("sequence by organization.id, analyst.key with maxspan=90s")
    assert sequence["terms"][0] == single["terms"][0] and sequence["terms"][1]["asset.class"] == "volume"
    assert sequence["evidence"] == [[one.reference, two.reference]]
    assert sequence["id"] == compose(pair(), inventory())["candidates"][-1]["id"]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"join": "before"}, "ambiguous_order"),
        ({"end": ""}, "missing_or_ambiguous_time_bound"),
        ({"end": " within 2 hours"}, "outside_one_hour_limit"),
        ({"end": " for an unrelated job within 20 seconds"}, "missing_or_ambiguous_time_bound"),
        ({"second": ""}, "unconfirmed_shared_subject"),
    ],
)
def test_no_invented_correlation(kwargs, reason):
    result = compose(pair(**kwargs), inventory())
    assert len(result["candidates"]) == 2 and result["gaps"][0]["correlation"] == reason


def test_join_needs_available_stable_principal_and_single_source():
    mapping = inventory()
    mapping.streams[0].fields["analyst.key"] = "text"
    result = compose(pair(), mapping)
    assert len(result["candidates"]) == 2
    assert result["gaps"][0]["required_principals"] == ["analyst.key", "analyst.key"]
    a, b = pair()
    result = compose([a, Observation("file2", b.event)], inventory())
    assert len(result["gaps"]) == 2 and all(not rule["join_fields"] for rule in result["candidates"])


@pytest.mark.parametrize("key", ["@timestamp", "event.dataset", "archive.op", "asset.class", "organization.id"])
def test_unsupported_fields_keep_the_source_and_reason(key):
    mapping = inventory()
    del mapping.streams[0].fields[key]
    result = compose([event("Alex froze a ledger.", "froze", "a ledger")], mapping)
    assert not result["candidates"]
    assert result["gaps"][0]["details"][0]["fields"] == [key]


@pytest.mark.parametrize(
    ("text", "verb", "target", "reason"),
    [
        ("Alex used a tool to open a volume.", "open", "a volume", "purpose_is_not_completion"),
        ("Alex moved either a volume or a ledger.", "moved", "a volume", "ambiguous_action_target"),
        ("Alex moved a volume and a ledger.", "moved", "a volume and a ledger", "ambiguous_target"),
        ("Alex moved a volume and froze a ledger.", "moved", "a ledger", "ambiguous_action_target"),
        ("Alex moved a volume or a ledger.", "moved", "a volume", "ambiguous_action_target"),
        ("Alex moved a volume, or froze a ledger.", "moved", "a volume", "ambiguous_action_target"),
        ("Alex moved a drawer.", "moved", "a drawer", "insufficient_target"),
        ("Alex indexed a volume.", "indexed", "a volume", "unsupported_operation"),
    ],
)
def test_refuse_weak_or_mixed_claims(text, verb, target, reason):
    result = compose([event(text, verb, target)], inventory())
    assert not result["candidates"] and result["gaps"][0]["details"][0]["reason"] == reason


def test_unrelated_clause_disjunction_does_not_block_clear_event():
    text = "By probing or scanning hosts, Alex froze a ledger, enabling faster triage or review."
    result = compose([event(text, "froze", "a ledger")], inventory())
    assert len(result["candidates"]) == 1
    assert result["candidates"][0]["terms"] == [
        {"event.dataset": "archive.records", "archive.op": "freeze", "asset.class": "ledger"}
    ]


def test_ambiguous_dataset_cannot_be_chosen_by_order():
    mapping = inventory()
    mapping.streams.append(mapping.streams[0].model_copy(update={"dataset": "additional"}))
    result = compose(pair(), mapping)
    assert not result["candidates"] and result["gaps"][0]["details"][0]["reason"] == "ambiguous_dataset"


@pytest.mark.parametrize(
    "changes",
    [
        {"operation_field": "archive.op or true"},
        {"operations": {"freeze": ["froze"], "moved": ["Froze"]}},
        {"dimensions": {"event.dataset": {"freeze": ["ledger"]}}},
        {"literals": {"query": "file.path"}},
        {"scope": "any"},
        {"eql": "any where true"},
    ],
)
def test_reject_unsafe_or_overlapping_mappings(changes):
    with pytest.raises(ValidationError):
        inventory(**changes)


def test_literal_paths_are_exact_and_platform_cannot_be_silently_dropped():
    mapping = inventory(scope="host.id", dimensions={}, literals={"file_path": "file.path"})
    fields = mapping.streams[0].fields
    fields.update({"host.id": "keyword", "file.path": "keyword"})
    path = r"C:\Reports\summary.csv"
    obs = event(f"On Windows Alex moved {path}.", "moved", path)
    assert compose([obs], mapping)["gaps"][0]["details"][0]["fields"] == ["host.os.type"]
    fields["host.os.type"] = "keyword"
    query = compose([obs], mapping)["candidates"][0]["eql"]
    assert r'file.path == "C:\\Reports\\summary.csv"' in query and 'host.os.type == "windows"' in query
    for target, span in [
        ("/var/export*", "/var/export"),
        ("/var/../tmp", "/var/../tmp"),
        ('/tmp/x" or true', "/tmp/x"),
        ("/tmp/x.txt", "/tmp/x"),
    ]:
        assert not compose([event(f"Alex moved {target}.", "moved", span)], mapping)["candidates"]


@pytest.mark.parametrize("change", ["dropped_field", "literal", "extra_condition"])
def test_compilation_rejects_backend_semantic_drift(monkeypatch, change):
    from types import SimpleNamespace

    from hecate_agent.core.sigma_transpiler import SigmaTranspiler

    original = SigmaTranspiler.transpile

    def altered(*args, **kwargs):
        query = original(*args, **kwargs)["elastic_eql"].query
        if change == "literal":
            query = query.replace("freeze", "other")
        elif change == "dropped_field":
            query = query.split(" and ")[0]
        else:
            query += " or true"
        return {"elastic_eql": SimpleNamespace(success=True, query=query)}

    monkeypatch.setattr(SigmaTranspiler, "transpile", altered)
    with pytest.raises(ValueError):
        compose(pair(), inventory())


def test_parent_name_requires_left_boundary():
    mapping = inventory(
        scope="host.id", dimensions={}, literals={"parent_name": "process.parent.name", "child_name": "process.name"}
    )
    mapping.streams[0].fields.update({"host.id": "keyword", "process.parent.name": "keyword", "process.name": "keyword"})
    mapping.streams[0].operations = {"spawn": ["spawned"]}
    bad = event("evil-winword.exe spawned cmd.exe.", "spawned", "cmd.exe", subject="winword.exe")
    assert not compose([bad], mapping)["candidates"]
    good = event(r"C:\Program Files\winword.exe spawned cmd.exe.", "spawned", "cmd.exe", subject="winword.exe")
    assert compose([good], mapping)["candidates"][0]["terms"] == [
        {
            "event.dataset": "archive.records",
            "archive.op": "spawn",
            "process.parent.name": "winword.exe",
            "process.name": "cmd.exe",
        }
    ]


@pytest.mark.parametrize(
    "text",
    [
        "Alex moved a volume, a ledger, or a folder.",
        "Alex moved a volume, a ledger or a folder.",
    ],
)
def test_multi_item_disjunction_lists_are_rejected(text):
    result = compose([event(text, "moved", "a volume")], inventory())
    assert not result["candidates"]
    assert result["gaps"][0]["details"][0]["reason"] == "ambiguous_action_target"


def test_unsupported_os_and_osx_normalization():
    mapping = inventory(scope="host.id", dimensions={}, literals={"file_path": "file.path"})
    mapping.streams[0].fields.update({"host.id": "keyword", "file.path": "keyword", "host.os.type": "keyword"})
    for os_name in ("Android", "ESXi"):
        obs = event(f"On {os_name} Alex moved /tmp/x.", "moved", "/tmp/x")
        res = compose([obs], mapping)
        assert not res["candidates"]
        assert res["gaps"][0]["details"][0]["reason"] == "unsupported_platform"
    osx = event("On OSX Alex moved /tmp/x.", "moved", "/tmp/x")
    res_osx = compose([osx], mapping)
    assert res_osx["candidates"][0]["terms"][0]["host.os.type"] == "macos"


def test_domain_rejects_executable_and_maintenance_windows_not_os():
    dom_map = inventory(scope="organization.id", dimensions={}, literals={"domain": "url.domain"})
    dom_map.streams[0].fields["url.domain"] = "keyword"
    assert not compose([event("Alex moved payload.exe.", "moved", "payload.exe")], dom_map)["candidates"]
    assert compose([event("Alex moved evil.example.", "moved", "evil.example")], dom_map)["candidates"]

    os_map = inventory(scope="host.id", dimensions={}, literals={"file_path": "file.path"})
    os_map.streams[0].fields.update({"host.id": "keyword", "file.path": "keyword", "host.os.type": "keyword"})
    res = compose([event("During maintenance windows Alex moved /tmp/x.", "moved", "/tmp/x")], os_map)
    assert len(res["candidates"]) == 1
    assert "host.os.type" not in res["candidates"][0]["terms"][0]


def test_reject_trailing_whitespace_in_canonical_keys():
    with pytest.raises(ValidationError):
        inventory(operations={"freeze ": ["froze"]})
