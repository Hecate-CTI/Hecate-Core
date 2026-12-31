"""Test events for report hunts. The model's replies are made up: this shows the plumbing, not good events."""

import json

import pytest

from hecate_agent.core import data_rules, report_events
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse
from hecate_agent.core.report_hunts import elastic_fields

REPORT = "The loader wrote a.docx to C:\\Windows\\Temp.\nIt then opened Word."
HUNT = {
    "title": "Document dropped in Temp",
    "query": 'file where file.name : "SECRET-QUERY*"',
    "quote": "The loader wrote a.docx",
}
WRITE = {"after_seconds": 0, "fields": {"event.category": "file", "file.name": "a.docx"}}
OPEN = {"after_seconds": 5, "fields": {"event.category": "process", "process.name": "WINWORD.EXE"}}
GOOD = {
    "number": 1,
    "events": [WRITE, OPEN],
    "near_misses": [{"event": 1, "field": "file.name", "value": "a.txt", "why": "not a document"}],
    "lookalike": {"what": "Word autosave", "events": [OPEN]},
}


class Reply(LLMProvider):
    provider_name = "test"
    model = "made-up"

    def __init__(self, *scenarios):
        self.scenarios, self.asked = list(scenarios), []

    def complete(self, messages, max_tokens=4096, temperature=0.7):
        self.asked.append(messages[-1]["content"])
        return LLMResponse(json.dumps({"scenarios": self.scenarios}), 1, 1, self.model, 1, 0.0)


def write(*scenarios, hunts=(HUNT,)):
    provider = Reply(*scenarios)
    with data_rules.job("public"):
        return report_events.write_events(REPORT, list(hunts), provider), provider


def test_the_writer_never_sees_the_query():
    _, provider = write(GOOD)
    assert "SECRET-QUERY" not in provider.asked[0]
    assert HUNT["quote"] in provider.asked[0] and REPORT in provider.asked[0]


def test_a_near_miss_is_the_real_activity_with_one_field_changed():
    (found,), _ = write(GOOD)
    assert found["problems"] == []
    assert found["match"] == [WRITE, OPEN]
    changed = {"after_seconds": 0, "fields": WRITE["fields"] | {"file.name": "a.txt"}}
    assert found["near_misses"] == [{"what": "not a document", "events": [changed, OPEN]}]
    assert found["lookalike"] == {"what": "Word autosave", "events": [OPEN]}


def test_a_near_miss_can_remove_a_field():
    (found,), _ = write(GOOD | {"near_misses": [{"event": 2, "field": "process.name", "value": None, "why": "x"}]})
    assert found["near_misses"][0]["events"][1]["fields"] == {"event.category": "process"}


@pytest.mark.parametrize(
    "broken",
    [
        {"events": []},
        {"events": [{"after_seconds": 0, "fields": {"acme.thing": "x"}}]},
        {"events": [{"after_seconds": 0, "fields": {"file.name": {"a": 1}}}]},
        {"events": [{"after_seconds": -1, "fields": {"file.name": "x"}}]},
        {"events": [{"after_seconds": 0, "fields": {"@timestamp": "2026-01-01"}}]},
        {"near_misses": []},
        {"near_misses": [{"event": 9, "field": "file.name", "value": "x", "why": "x"}]},
        {"near_misses": [{"event": 1, "field": "file.name", "value": "a.docx", "why": "same value"}]},
        {"lookalike": None},
    ],
)
def test_unusable_events_are_a_problem_and_never_a_result(broken):
    (found,), _ = write(GOOD | broken)
    assert found["problems"]


def test_a_hunt_the_writer_skipped_is_a_problem():
    found, _ = write(GOOD, hunts=(HUNT, HUNT))
    assert [bool(one["problems"]) for one in found] == [False, True]


def test_a_private_report_is_refused_before_any_call():
    provider = Reply(GOOD)
    with data_rules.job("private"), pytest.raises(data_rules.DataRuleError):
        report_events.write_events(REPORT, [HUNT], provider)
    assert provider.asked == []


def test_only_the_process_signature_fields_elastic_has_are_known():
    # This used to lock in process.code_signature.signed, which Elastic does not have.
    known = {name.rsplit(".", 1)[1] for name in elastic_fields() if name.startswith("process.code_signature.")}
    assert known == {"exists", "trusted", "status", "subject_name"}


def test_an_event_can_happen_many_times_and_a_near_miss_keeps_that():
    often = WRITE | {"repeat": 300, "every_seconds": 0.5}
    (found,), provider = write(GOOD | {"events": [often]})
    assert found["problems"] == []
    assert (found["match"][0]["repeat"], found["match"][0]["every_seconds"]) == (300, 0.5)
    assert found["near_misses"][0]["events"][0]["repeat"] == 300
    assert "repeat" in provider.asked[0]


@pytest.mark.parametrize("wrong", [{"repeat": 0}, {"repeat": "many"}, {"repeat": True}, {"repeat": 2, "every_seconds": -1}])
def test_an_unusable_repeat_is_a_problem(wrong):
    (found,), _ = write(GOOD | {"events": [WRITE | wrong]})
    assert found["problems"]


def test_a_huge_repeat_is_capped_so_the_lab_can_hold_it():
    (found,), _ = write(GOOD | {"events": [WRITE | {"repeat": 32000, "every_seconds": 0.004}]})
    assert found["match"][0]["repeat"] == report_events.MOST_REPEATS


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("process.name", "calc.exe", {"process.name": "calc.exe", "process.executable": "C:\\Tools\\calc.exe"}),
        ("process.executable", "D:\\x\\calc.exe", {"process.name": "calc.exe", "process.executable": "D:\\x\\calc.exe"}),
        ("process.name", None, {}),
    ],
)
def test_a_near_miss_changes_a_name_and_its_path_together(field, value, expected):
    """A real event never names one program and gives the path of another."""
    start = {
        "after_seconds": 0,
        "fields": {"event.category": "process", "process.name": "a.exe", "process.executable": "C:\\Tools\\A.exe"},
    }
    (found,), _ = write(GOOD | {"events": [start], "near_misses": [{"event": 1, "field": field, "value": value, "why": "x"}]})
    assert found["near_misses"][0]["events"][0]["fields"] == {"event.category": "process"} | expected
    assert found["match"][0]["fields"] == start["fields"]


def test_a_path_that_names_something_else_is_left_alone():
    start = {"after_seconds": 0, "fields": {"file.name": "a.txt", "file.path": "/tmp/other"}}
    (found,), _ = write(
        GOOD | {"events": [start], "near_misses": [{"event": 1, "field": "file.name", "value": "b.txt", "why": "x"}]}
    )
    assert found["near_misses"][0]["events"][0]["fields"] == {"file.name": "b.txt", "file.path": "/tmp/other"}


@pytest.mark.parametrize(
    ("dataset", "bad_field", "bad_value"),
    [
        ("o365.audit", "host.os.type", "windows"),
        ("o365.audit", "process.pid", 1234),
        ("azure.signinlogs", "host.id", "win-01"),
        ("azure.signinlogs", "process.name", "powershell.exe"),
        ("azure.auditlogs", "registry.path", "HKLM\\Software\\Run"),
    ],
)
def test_cloud_events_cannot_include_endpoint_only_fields(dataset, bad_field, bad_value):
    bad = {"after_seconds": 0, "fields": {"event.dataset": dataset, "event.category": "iam", bad_field: bad_value}}
    (found,), _ = write(GOOD | {"events": [bad]})
    assert found["problems"] and bad_field in found["problems"][0]

    # Elastic's o365.audit ingest pipeline writes host.id (tenant) and process.name (app/client process),
    # and moves Operation/ClientIP into ECS event.action/source.ip.
    ok = {
        "after_seconds": 0,
        "fields": {
            "event.dataset": "o365.audit",
            "event.category": "file",
            "event.action": "FileDownloaded",
            "source.ip": "198.51.100.10",
            "host.id": "tenant-id-01",
            "process.name": "SharePoint",
            "file.name": "archive.zip",
        },
    }
    (good_found,), _ = write(
        GOOD
        | {
            "events": [ok],
            "near_misses": [{"event": 1, "field": "event.action", "value": "FilePreviewed", "why": "preview"}],
            "lookalike": {"what": "normal download", "events": [ok]},
        }
    )
    assert good_found["problems"] == []


def change_one(fields, name, value):
    event = {"after_seconds": 0, "fields": fields}
    change = {"event": 1, "field": name, "value": value, "why": "different activity"}
    (scenario,), _ = write(GOOD | {"events": [event], "near_misses": [change]})
    return scenario


@pytest.mark.parametrize(
    ("event_type", "action", "field", "value", "expected_type", "expected_action"),
    [
        ("creation", "creation", "event.type", "deletion", "deletion", "deletion"),
        ("deletion", "deleted", "event.action", "create", "creation", "create"),
        (["creation"], "file_creation", "event.type", ["deletion"], ["deletion"], "file_deletion"),
        (["deletion"], "file_deleted", "event.action", "file_created", ["creation"], "file_created"),
        ("start", "start", "event.type", "end", "end", "end"),
        ("end", "end", "event.action", "start", "start", "start"),
        ("end", ["process_terminated"], "event.type", "start", "start", ["process_started"]),
    ],
)
def test_repair_keeps_the_requested_edit_and_fixes_its_partner(
    event_type, action, field, value, expected_type, expected_action
):
    original = {"event.type": event_type, "event.action": action}
    result = change_one(original, field, value)
    assert not result["problems"] and not result.get("dropped_near_misses")
    assert result["match"][0]["fields"] == original
    (near,) = result["near_misses"]
    assert near["events"][0]["fields"] == {"event.type": expected_type, "event.action": expected_action}
    assert near["repair"]["change"]["field"] == field
    assert "event.action" in near["repair"]["reason"]


@pytest.mark.parametrize(
    ("direction", "source", "destination", "field", "value", "expected"),
    [
        ("outbound", "10.0.0.3", "8.8.8.8", "network.direction", "inbound", ("inbound", "8.8.8.8", "10.0.0.3")),
        ("ingress", "1.1.1.1", "192.168.1.3", "network.direction", "egress", ("egress", "192.168.1.3", "1.1.1.1")),
        ("inbound", "1.1.1.1", "8.8.8.8", "source.ip", "172.16.0.1", ("outbound", "172.16.0.1", "8.8.8.8")),
        ("egress", "8.8.8.8", "1.1.1.1", "destination.ip", "192.168.1.3", ("ingress", "8.8.8.8", "192.168.1.3")),
        (
            "egress",
            "fd00::1",
            "2606:4700:4700::1111",
            "network.direction",
            "ingress",
            ("ingress", "2606:4700:4700::1111", "fd00::1"),
        ),
    ],
)
def test_repair_respects_which_network_field_changed(direction, source, destination, field, value, expected):
    fields = {"network.direction": direction, "source.ip": source, "destination.ip": destination}
    result = change_one(fields, field, value)
    assert not result["problems"] and result["match"][0]["fields"] == fields
    (near,) = result["near_misses"]
    assert near["events"][0]["fields"] == dict(zip(fields, expected))
    assert near["repair"]["change"]["value"] == value


def test_reversing_a_flow_moves_the_endpoints_together():
    fields = {
        "network.direction": "outbound",
        "source.ip": "10.0.0.3",
        "destination.ip": "8.8.8.8",
        "source.port": 53000,
        "destination.port": 53,
        "destination.address": "8.8.8.8",
        "network.transport": "udp",
    }
    result = change_one(fields, "network.direction", "inbound")
    assert result["near_misses"][0]["events"][0]["fields"] == {
        "network.direction": "inbound",
        "destination.ip": "10.0.0.3",
        "source.ip": "8.8.8.8",
        "destination.port": 53000,
        "source.port": 53,
        "source.address": "8.8.8.8",
        "network.transport": "udp",
    }


@pytest.mark.parametrize(
    ("source", "destination"),
    [
        ("10.0.0.3", "192.168.1.1"),
        ("1.1.1.1", "8.8.8.8"),
        ("192.0.2.1", "8.8.8.8"),
        ("127.0.0.1", "8.8.8.8"),
        ("100.64.0.2", "8.8.8.8"),
        ("10.0.0.3", "224.0.0.1"),
        ("10.0.0.3", "2606:4700:4700::1111"),
        ("invalid", "8.8.8.8"),
        (["10.0.0.3", "1.1.1.1"], "8.8.8.8"),
    ],
)
def test_uncertain_ip_pairs_do_not_imply_direction(source, destination):
    fields = {"source.ip": source, "destination.ip": destination}
    (near,) = change_one(fields, "network.direction", "inbound")["near_misses"]
    assert "repair" not in near and near["events"][0]["fields"] == fields | {"network.direction": "inbound"}


@pytest.mark.parametrize(
    ("event_type", "action"),
    [
        ("change", "rename"),
        ("deletion", "policy-creation"),
        ("start", "creation"),
        ("creation", "created"),
        (["creation", "deletion"], "creation"),
        ("access", "connection_attempted"),
    ],
)
def test_compatible_or_uncertain_actions_are_accepted(event_type, action):
    (near,) = change_one({"event.type": event_type}, "event.action", action)["near_misses"]
    assert "repair" not in near and near["events"][0]["fields"] == {"event.type": event_type, "event.action": action}


def test_problem_is_local_to_one_scenario_in_a_batch():
    bad = GOOD | {
        "lookalike": {"events": [{"after_seconds": 0, "fields": {"event.type": "deletion", "event.action": "creation"}}]}
    }
    (first, second), _ = write(bad, GOOD | {"number": 2}, hunts=(HUNT, HUNT))
    assert first["problems"] and not first["match"]
    assert second["match"] and not second["problems"]


@pytest.mark.parametrize("position", [1, 2])
def test_one_contradictory_near_miss_keeps_the_hunt_testable(position):
    created = WRITE | {"fields": WRITE["fields"] | {"event.type": "creation", "event.action": "creation"}}
    bad = {"event": 1, "field": "event.type", "value": "deletion", "why": "file removed"}
    changes = list(GOOD["near_misses"])
    changes.insert(position - 1, bad)
    (scenario,), _ = write(GOOD | {"events": [created, OPEN], "near_misses": changes})

    # Runner tests the hunt against these controls only when problems is empty.
    assert scenario["problems"] == []
    assert scenario["match"] == [created, OPEN]
    assert scenario["lookalike"] == GOOD["lookalike"]
    renamed = created | {"fields": created["fields"] | {"file.name": "a.txt"}}
    assert len(scenario["near_misses"]) == 2
    repaired, other = scenario["near_misses"] if position == 1 else reversed(scenario["near_misses"])
    assert other == {"what": "not a document", "events": [renamed, OPEN]}
    assert repaired["what"] == "file removed" and repaired["repair"]["change"] == bad
    assert repaired["events"][0]["fields"] == WRITE["fields"] | {"event.type": "deletion", "event.action": "deletion"}
    assert repaired["events"][1] == OPEN


def test_contradictory_match_is_still_a_blocking_problem():
    bad = WRITE | {"fields": WRITE["fields"] | {"event.type": "deletion", "event.action": "creation"}}
    (scenario,), _ = write(GOOD | {"events": [bad]})
    assert "event.action" in scenario["problems"][0]
    assert not scenario["match"] and not scenario["near_misses"] and scenario["lookalike"] is None


def test_contradictory_flow_in_the_lookalike_is_still_a_blocking_problem():
    fields = {"network.direction": "inbound", "source.ip": "10.0.0.3", "destination.ip": "8.8.8.8"}
    (scenario,), _ = write(GOOD | {"lookalike": {"events": [{"after_seconds": 0, "fields": fields}]}})
    assert "network.direction" in scenario["problems"][0] and not scenario["match"]


def test_an_ip_edit_updates_a_matching_address_alias_when_repairing_direction():
    fields = {"network.direction": "inbound", "source.ip": "1.1.1.1", "source.address": "1.1.1.1", "destination.ip": "8.8.8.8"}
    result = change_one(fields, "source.ip", "10.0.0.4")
    assert result["near_misses"][0]["events"][0]["fields"] == fields | {
        "network.direction": "outbound",
        "source.ip": "10.0.0.4",
        "source.address": "10.0.0.4",
    }


def test_a_flow_that_cannot_be_reversed_with_known_fields_drops_only_that_near_miss(monkeypatch):
    known = elastic_fields() - {"destination.geo.country_iso_code"}
    monkeypatch.setattr(report_events, "elastic_fields", lambda: known)
    fields = {
        "network.direction": "outbound",
        "source.ip": "10.0.0.3",
        "destination.ip": "8.8.8.8",
        "source.geo.country_iso_code": "GB",
    }
    reverse = {"event": 1, "field": "network.direction", "value": "inbound"}
    (scenario,), _ = write(
        GOOD | {"events": [WRITE | {"fields": WRITE["fields"] | fields}], "near_misses": [reverse, *GOOD["near_misses"]]}
    )
    assert not scenario["problems"] and len(scenario["near_misses"]) == 1
    (drop,) = scenario["dropped_near_misses"]
    assert drop["change"] == reverse and "destination.geo.country_iso_code" in drop["reason"]


CONNECT = {
    "event.category": "network",
    "event.type": "start",
    "event.action": "connection_attempted",
    "event.dataset": "endpoint.events.network",
    "host.id": "h1",
    "host.os.type": "windows",
    "user.name": "ana",
    "process.entity_id": "p1",
    "process.name": "settings.exe",
    "process.executable": "C:\\Temp\\settings.exe",
    "destination.ip": "8.8.8.8",
}
STARTED = {
    "event.category": "process",
    "event.type": "start",
    "event.action": "start",
    "event.dataset": "endpoint.events.process",
} | {name: CONNECT[name] for name in CONNECT if name.startswith(("host.", "user.", "process."))}


def endpoint(*events, near=None, lookalike=None):
    (found,), _ = write(
        GOOD
        | {
            "events": [{"after_seconds": n * 5, "fields": fields} for n, fields in enumerate(events)],
            "near_misses": [near or {"event": 1, "field": "destination.ip", "value": "1.1.1.1", "why": "x"}],
            "lookalike": {"what": "y", "events": [{"after_seconds": 0, "fields": lookalike or OPEN["fields"]}]},
        }
    )
    assert found["problems"] == []
    return found


def test_a_program_seen_only_in_later_events_gets_the_start_it_must_have_had():
    found = endpoint(CONNECT, CONNECT)
    start, *rest = found["match"]
    assert start == {"after_seconds": 0, "fields": STARTED, "added": "process start"}
    assert [event["after_seconds"] for event in rest] == [1, 6]
    assert [event["fields"] for event in rest] == [CONNECT, CONNECT]


def test_near_misses_and_lookalikes_get_a_start_that_fits_their_own_events():
    benign = CONNECT | {
        "process.entity_id": "p2",
        "process.name": "updater.exe",
        "process.executable": "C:\\Temp\\updater.exe",
    }
    near = {"event": 1, "field": "process.name", "value": "chrome.exe", "why": "another program"}
    found = endpoint(CONNECT, near=near, lookalike=benign)
    for events, name in ((found["near_misses"][0]["events"], "chrome.exe"), (found["lookalike"]["events"], "updater.exe")):
        assert events[0]["added"] == "process start"
        assert events[0]["fields"]["process.executable"] == f"C:\\Temp\\{name}"


def test_a_near_miss_that_breaks_the_link_to_the_program_does_not_get_a_new_start():
    near = {"event": 2, "field": "process.entity_id", "value": "p9", "why": "another process"}
    events = endpoint(CONNECT, CONNECT, near=near)["near_misses"][0]["events"]
    assert [event["fields"]["process.entity_id"] for event in events if "added" in event] == ["p1"]


@pytest.mark.parametrize(
    "events",
    [
        (STARTED, CONNECT),
        ({name: value for name, value in CONNECT.items() if name != "process.entity_id"},),
        ({name: value for name, value in CONNECT.items() if name != "host.os.type"},),
    ],
)
def test_no_start_is_added_when_it_is_there_or_the_program_is_not_known(events):
    assert [event["fields"] for event in endpoint(*events)["match"]] == list(events)


def test_a_start_for_another_source_does_not_claim_to_come_from_elastic_defend():
    start = endpoint(CONNECT | {"event.dataset": "windows.sysmon_operational"})["match"][0]
    assert "event.dataset" not in start["fields"] and start["fields"]["event.type"] == "start"
