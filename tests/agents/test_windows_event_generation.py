"""Regression coverage for event-specific Windows briefs and native EQL."""

from pathlib import PureWindowsPath
from unittest.mock import patch

import pytest
import yaml

from hecate_agent.agents.llm.sigma.windows_events import event_rules
from hecate_agent.agents.llm.sigma_generator import (
    SigmaGenerationInput,
    SigmaGeneratorAgent,
    applicable_logsources,
)
from hecate_agent.api import generate_sigma_with_metrics
from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from hecate_agent.core.sigma_semantics import field_outside_category

RUN_KEY = PureWindowsPath(r"\REGISTRY\MACHINE\SOFTWARE", "Microsoft", "Windows", "CurrentVersion")
IMAGE = r"C:\Users\Example User\Downloads\sample.exe"
TASK = "Windows Security event 4698 for creation and 4702 for changes to a task command in Downloads or local Temp."
LSASS = "Windows Sysmon event ID 10 access to lsass.exe from Downloads or local Temp."
CHROME = "Windows Security EID 4663 reads of Chrome Login Data."
REGISTRY = "Windows Security event 4657 registry Run and RunOnce values in Downloads or local Temp."


@pytest.mark.parametrize(
    "brief,technique,category,code,positive,negative",
    [
        (
            LSASS,
            "T1003.001",
            "process_access",
            10,
            dict(SourceImage=IMAGE, TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x1010"),
            dict(GrantedAccess="0x1000"),
        ),
        (
            CHROME,
            "T1555.003",
            "windows_file_read",
            4663,
            dict(
                ObjectType="File",
                ProcessName=IMAGE,
                AccessMask="0x1",
                ObjectName=r"C:\Users\Example\AppData\Local\Google\Chrome\User Data\Profile 2\Login Data",
            ),
            dict(ProcessName=r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ),
        (
            REGISTRY,
            "T1547.001",
            "windows_registry_value",
            4657,
            dict(ObjectName=str(RUN_KEY / "RunOnce"), NewValue=f'"{IMAGE}"'),
            dict(NewValue=f'agent.exe "{IMAGE}"'),
        ),
        (
            TASK,
            "T1053.005",
            "windows_task_change",
            4702,
            dict(TaskExecCommand=IMAGE),
            dict(TaskExecCommand=r"C:\Windows\system32\example.exe", TaskContentNew=f"<Description>{IMAGE}</Description>"),
        ),
    ],
)
def test_native_rule_and_elastic_artifact(tmp_path, brief, technique, category, code, positive, negative):
    reference = "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
    payload = dict(
        hypothesis="Review the observed activity",
        threat_intel=f"{brief} {technique}. Windows only. {reference}",
        platforms=["Windows"],
        techniques=[] if code in (10, 4663) else [technique, "T1059", "T1105"],
        references=[reference],
    )
    with patch.object(SigmaGeneratorAgent, "_get_provider", side_effect=AssertionError("unexpected model call")):
        output, files, metadata = generate_sigma_with_metrics(payload, out_dir=tmp_path)
    assert metadata["success"] and metadata["llm_calls"] == 0
    assert output.logsources_considered == [category] and not output.rejected
    (rule,) = output.rules
    assert rule.origin == "deterministic"
    doc = yaml.safe_load(rule.rule_yaml)
    assert doc["status"] == "experimental"
    assert doc["tags"] == [f"attack.{technique.lower()}"]
    sysmon = code == 10
    assert doc["logsource"] == (
        {"product": "windows", "category": category} if sysmon else {"product": "windows", "service": "security"}
    )
    event = dict(
        EventID=code,
        Channel="Microsoft-Windows-Sysmon/Operational" if sysmon else "Security",
        Provider_Name="Microsoft-Windows-Sysmon" if sysmon else "Microsoft-Windows-Security-Auditing",
        **positive,
    )
    ev = SigmaEvaluator(rule.rule_yaml)
    assert ev.matches(event)
    assert not ev.matches(event | negative)
    for mismatch in [{"Channel": "Other"}, {"Provider_Name": "Other"}, {"EventID": 1}]:
        assert not ev.matches(event | mismatch)
    assert not ev.errors
    (query,) = [f.read_text() for f in files if f.suffix == ".eql"]
    for key in ["host.os.type", "winlog.provider_name", "winlog.channel", "event.code"]:
        assert key in query
    moved = {
        10: {"SourceImage": "process.executable"},
        4663: {"ProcessName": "process.executable"},
        4702: {"TaskExecCommand": "winlog.scheduled_task.actions.command"},
    }.get(code, {})
    for key in positive:
        raw = "winlog.event_data." + key
        assert moved.get(key, raw) in query
        if key in moved:
            assert raw not in query
    if code not in (10, 4663):
        assert "process.executable" not in query
    assert "TaskContent" not in query


@pytest.mark.parametrize(
    "brief",
    [
        "Windows T1003.001 only.",
        "Sysmon event 10 LSASS https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
        "Windows Security event 4657 for a different value.",
        "Windows Security event 4663 Chrome Login Data on thread creation.",
        "Windows Security event 4698 task description mentions Downloads.",
        "Windows without Sysmon event 10. LSASS access from Downloads.",
    ],
)
def test_unsubstantiated_sources(brief):
    assert not event_rules(brief, ["Windows"])


def test_task_event_scope_and_explicit_overrides():
    agent = SigmaGeneratorAgent(llm_enabled=False)
    data = SigmaGenerationInput(hypothesis=LSASS, threat_intel=TASK.split(" and 4702")[0] + " task command in Downloads.")
    result = agent.execute(data)
    assert result.success
    assert yaml.safe_load(result.data.rules[0].rule_yaml)["detection"]["selection"]["EventID"] == 4698
    data.logsources = ["process_access"]
    assert not agent.execute(data).success
    data.logsources = ["windows_task_change"]
    data.platforms = ["Linux"]
    assert not agent.execute(data).success
    data.platforms = ["Windows"]
    data.review_rules = True
    assert not agent.execute(data).success


def test_other_sources_still_selected():
    assert not event_rules(LSASS, ["macOS"])
    assert "process_creation" in applicable_logsources(["T1059"])
    sources = applicable_logsources(
        ["T1059", "T1003.001"], ["domain"], event_sources=["process_access"], threat_intel=f"{LSASS} T1003.001 and T1059"
    )
    assert {"dns_query", "process_creation", "process_access"} <= set(sources)
    assert field_outside_category({"selection": {"Image": "example.exe"}}, "process_access")


def test_brief_does_not_expand_to_other_locations_or_registry_keys():
    template = event_rules("Windows Security event 4657 registry RunOnce key in Downloads.", [])["windows_registry_value"]
    selection = template.detection("windows_registry_value")["selection"]
    assert selection["ObjectName|re|i"].endswith("RunOnce$")
    assert "Temp" not in selection["NewValue|re|i"]


def test_hypothesis_and_technique_alone_do_not_select_a_template():
    data = SigmaGenerationInput(hypothesis=LSASS, techniques=["T1003.001"], platforms=["Windows"])
    result = SigmaGeneratorAgent(llm_enabled=False).execute(data)
    assert not result.success
    assert "process_access" not in result.data.logsources_considered
    assert not event_rules("Security event 4663 Chrome Login Data reads.", [])


def test_non_template_windows_rules_still_use_the_default_pipeline():
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler

    other = yaml.safe_dump(
        {
            "title": "Generic Security audit event",
            "logsource": {"product": "windows", "service": "security"},
            "detection": {"selection": {"EventID": 4688, "ProcessName": "example.exe"}, "condition": "selection"},
        }
    )
    result = SigmaTranspiler().transpile(other, ["elastic_eql"])["elastic_eql"]
    assert result.success
    assert "winlog.event_data.ProcessName" not in result.query
    assert 'host.os.type:"windows"' in result.query
