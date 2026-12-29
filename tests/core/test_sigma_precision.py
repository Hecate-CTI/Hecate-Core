"""Check pre-publication rules with inert field values, without LLM or SIEM access."""

import pytest
import yaml

from hecate_agent.core.publish_check import evaluate_hunt
from hecate_agent.core.sigma_precision import precision_problem
from hecate_agent.core.sigma_review_policy import review_block_reason
from hecate_agent.core.sigma_semantics import semantic_problem


def rule(category, detection, title="Behavioral observation"):
    return {"title": title, "logsource": {"category": category}, "detection": detection, "level": "medium"}


@pytest.mark.parametrize(
    "condition",
    [
        "selection and not internal",
        "selection and not (internal)",
        "selection and not 1 of int*",
        "(selection or guarded) and not internal",
        "(selection and not internal) or guarded",
    ],
)
def test_missing_ip_cannot_make_an_exclusion_fire(condition):
    detection = {
        "selection": {"Initiated": True},
        "guarded": {"DestinationIp|cidr": ["0.0.0.0/0", "::/0"]},
        "internal": {"DestinationIp|cidr": ["10.0.0.0/8", "fc00::/7"]},
        "condition": condition,
    }
    assert "DestinationIp" in precision_problem(detection, "network_connection")
    detection["selection"]["DestinationIp|exists"] = True
    assert "malformed" in precision_problem(detection, "network_connection")
    detection["selection"]["DestinationIp|cidr"] = ["0.0.0.0/0", "::/0"]
    assert precision_problem(detection, "network_connection") is None


@pytest.mark.parametrize(
    ("category", "selector", "title", "message"),
    [
        ("webserver", {"cs-cookie|contains": [";", "%60"]}, "Session activity", "cookie separator"),
        ("webserver", {"cs-uri-query|contains": ["%27", "'"]}, "Filter activity", "apostrophe"),
        ("webserver", {"cs-uri-query|contains": ["%3b", "|"]}, "Registration parameter", "unrelated"),
        ("process_creation", {"ParentImage|contains": "engine"}, "Child process", "directory name"),
        ("process_creation", {"CommandLine|contains": ["-d", "-c"]}, "Option change", "filename"),
    ],
)
def test_ambiguous_selectors_block_even_when_kept_by_model(category, selector, title, message):
    detection = {"test": [selector], "condition": "test"}
    doc = rule(category, detection, title)
    doc["hecate_review"] = {"verdict": "keep"}
    assert message in semantic_problem(detection, category, title)
    assert message in review_block_reason(doc)
    report = evaluate_hunt("", [("rule.yml", yaml.safe_dump(doc))])
    assert sum(message in item.message for item in report.blocking()) == 1


def test_flags_with_other_command_line_requirements():
    d = {
        "flag": {"CommandLine|contains": ["-d", "-c"]},
        "attr": {"CommandLine|contains": "quarantine", "Image|endswith": "/xattr"},
        "condition": "flag and attr",
    }
    assert "filename" in precision_problem(d, "process_creation")
    d["flag"] = {"CommandLine|contains": [" -d ", " -c "]}
    assert not precision_problem(d, "process_creation")


def test_corroboration_and_exclusions_do_not_trigger_literal_checks():
    d = {
        "quote": {"cs-uri-query|contains": "'"},
        "extra": {"cs-uri-query|contains": "additional-marker"},
        "condition": "quote and extra",
    }
    assert not precision_problem(d, "webserver")
    d["condition"] = "extra and not quote"
    assert not precision_problem(d, "webserver")
    d["condition"] = "quote or extra"
    assert precision_problem(d, "webserver")
    d = {"selection": {"cs-cookie|contains|all": [";", "specific-marker"]}, "condition": "selection"}
    assert not precision_problem(d, "webserver")


@pytest.mark.parametrize(
    ("category", "selector"),
    [
        ("file_event", {"TargetFilename|startswith": ["/opt/service/", "/etc/schedules/"]}),
        ("webserver", {"cs-method": "POST", "cs-uri-stem|startswith": "/admin/"}),
    ],
)
def test_context_only_rules_are_for_review_above_low_priority(category, selector):
    doc = rule(category, {"selection": selector, "condition": "selection"})
    report = evaluate_hunt("", [("rule.yml", yaml.safe_dump(doc))])
    assert any(f.check == "context" and f.severity == "review" for f in report.findings)
    doc["level"] = "low"
    assert not any(f.check == "context" for f in evaluate_hunt("", [("rule.yml", yaml.safe_dump(doc))]).findings)
