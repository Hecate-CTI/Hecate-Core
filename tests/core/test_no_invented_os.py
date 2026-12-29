"""An operating system is named only when the hunt or the rule itself shows it."""

import pytest
import yaml

from hecate_agent.agents.llm.sigma.models import SigmaGenerationInput, SigmaRule
from hecate_agent.agents.llm.sigma_generator import SigmaGeneratorAgent
from hecate_agent.core.sigma_transpiler import SigmaTranspiler, implied_os

OS_FILTERS = ("host.os.type", "EndpointOS", "event_platform")
NEUTRAL = {
    "process_creation": {"CommandLine|contains": "--stage-two"},
    "file_event": {"TargetFilename|contains": "stage-two"},
    "network_connection": {"DestinationIp": "203.0.114.9"},
    "dns_query": {"QueryName": "a.example.net"},
}


def rule(category, selection, **source):
    return yaml.safe_dump(
        {
            "title": "Test rule",
            "logsource": {"category": category, **source},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )


@pytest.mark.parametrize("category", NEUTRAL)
def test_no_target_scopes_a_rule_that_shows_no_os(category):
    for target, result in SigmaTranspiler().transpile(rule(category, NEUTRAL[category])).items():
        assert result.status in {"ok", "unsupported"}, (target, result.error_message)
        assert not any(name in (result.query or "") for name in OS_FILTERS), (target, result.query)


def test_crowdstrike_says_it_needs_an_os_for_process_rules():
    result = SigmaTranspiler().transpile(rule("process_creation", NEUTRAL["process_creation"]), ["crowdstrike_cql"])
    assert result["crowdstrike_cql"].status == "unsupported"
    assert "operating system" in result["crowdstrike_cql"].error_message


@pytest.mark.parametrize(
    "category, selection, expected",
    [
        ("process_creation", {"Image|endswith": "\\cmd.exe"}, "windows"),
        ("process_creation", {"CommandLine|contains": "%APPDATA%"}, "windows"),
        ("process_creation", {"CommandLine|contains": "a%20b%20c"}, ""),
        ("process_creation", {"CommandLine|re": "curl\\s+-o"}, ""),
        ("process_creation", {"Image|endswith": "/bash"}, "unix"),
        ("process_creation", {"Image|endswith": ["/bash", "\\cmd.exe"]}, ""),
        ("registry_event", {"Details": "1"}, "windows"),
        ("dns_query", {"QueryName": "a.example.net"}, ""),
    ],
)
def test_implied_os(category, selection, expected):
    assert implied_os(category, {"selection": selection, "condition": "selection"}) == expected


def split(category, selection, platforms, **source):
    text = rule(category, selection, **source)
    request = SigmaGenerationInput(hypothesis="h", platforms=platforms)
    return SigmaGeneratorAgent._one_rule_per_os([SigmaRule(category, "Test rule", text)], request)


def products(rules):
    return [yaml.safe_load(item.rule_yaml)["logsource"].get("product") for item in rules]


def test_a_multi_os_hunt_gets_one_rule_per_os():
    kept, rejected = split("dns_query", NEUTRAL["dns_query"], ["Windows", "Linux", "macOS"])
    assert not rejected and products(kept) == ["windows", "linux", "macos"]
    assert len({yaml.safe_load(item.rule_yaml)["id"] for item in kept}) == 3
    assert len({item.filename for item in kept}) == 3
    assert all(item.conversions["elastic_eql"]["status"] == "ok" for item in kept)


def test_paths_narrow_the_split_and_a_named_os_is_kept():
    assert products(split("process_creation", {"Image|endswith": "/bash"}, ["Windows", "Linux", "macOS"])[0]) == [
        "linux",
        "macos",
    ]
    assert products(split("process_creation", {"Image|endswith": "\\a.exe"}, ["Windows", "Linux"])[0]) == ["windows"]
    assert products(split("dns_query", NEUTRAL["dns_query"], ["Windows", "Linux"], product="linux")[0]) == ["linux"]


def test_a_single_os_or_unknown_scope_is_left_alone():
    for platforms in ([], ["Linux"], ["Linux", "Containers"]):
        kept, rejected = split("dns_query", NEUTRAL["dns_query"], platforms)
        assert not rejected and products(kept) == [None]


def test_a_rule_that_fits_no_os_of_the_hunt_is_rejected_with_a_reason():
    kept, rejected = split("process_creation", {"Image|endswith": "\\a.exe"}, ["Linux", "macOS"])
    assert not kept and "do not fit any operating system" in rejected[0]
