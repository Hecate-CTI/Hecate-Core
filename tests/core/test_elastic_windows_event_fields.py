"""Post-ingest field names for the Windows event schemas used by Sigma."""

import pytest
import yaml

from hecate_agent.core.sigma_transpiler import SigmaTranspiler


def convert(code, fields, *, sysmon=False, scoped=True):
    source = {"category": "process_access"} if sysmon else {"service": "security"}
    selection = {"EventID": code, **fields}
    if scoped:
        selection.update(
            Channel="Microsoft-Windows-Sysmon/Operational" if sysmon else "Security",
            Provider_Name="Microsoft-Windows-Sysmon" if sysmon else "Microsoft-Windows-Security-Auditing",
        )
    raw = yaml.safe_dump(
        {
            "title": "Windows event conversion",
            "logsource": {"product": "windows", **source},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )
    return SigmaTranspiler().transpile(raw, ["elastic_eql"])["elastic_eql"]


def test_sysmon_10_moves_the_source_and_keeps_the_target():
    result = convert(
        10,
        {
            "SourceImage": "client.exe",
            "SourceProcessId": 456,
            "SourceProcessGUID": "source-guid",
            "TargetImage": "server.exe",
            "TargetProcessId": "987",
            "TargetProcessGUID": "target-guid",
            "GrantedAccess": "0x10",
        },
        sysmon=True,
    )
    assert result.success, result.error_message
    assert 'process.executable:"client.exe"' in result.query
    assert "process.pid==456" in result.query
    assert 'process.entity_id:"source-guid"' in result.query
    assert "winlog.event_data.Source" not in result.query
    for name in ("TargetImage", "TargetProcessId", "TargetProcessGUID", "GrantedAccess"):
        assert f"winlog.event_data.{name}" in result.query


@pytest.mark.parametrize("pid", [1112, "1112", "0x458"])
def test_security_4663_moves_process_and_decodes_pid(pid):
    result = convert(4663, {"AccessMask": "0x1", "ProcessName": "editor.exe", "ProcessId": pid})
    assert result.success, result.error_message
    assert 'process.executable:"editor.exe"' in result.query
    assert "process.pid==1112" in result.query
    assert "winlog.event_data.Process" not in result.query
    assert "winlog.event_data.AccessMask" in result.query


@pytest.mark.parametrize("scoped", [True, False])
def test_security_4657_keeps_process_name_even_after_4663(scoped):
    for code, field in ((4663, "process.executable"), ("4657", "winlog.event_data.ProcessName")):
        result = convert(code, {"ProcessName": "editor.exe"}, scoped=scoped)
        assert result.success, result.error_message
        assert f'{field}:"editor.exe"' in result.query
        assert 'winlog.channel:"Security"' in result.query


@pytest.mark.parametrize("code", [4698, "4702", [4698, 4702]])
def test_task_command_uses_the_searchable_action_field(code):
    result = convert(code, {"TaskExecCommand|endswith": "launch.exe", "TaskName": "example"})
    assert result.success, result.error_message
    assert 'winlog.scheduled_task.actions.command:"*launch.exe"' in result.query
    assert "winlog.event_data.TaskName" in result.query
    assert "TaskExecCommand" not in result.query


def test_security_event_ids_with_different_process_mappings_cannot_share_a_query():
    result = convert([4657, 4663], {"ProcessName": "editor.exe"})
    assert not result.success and not result.query
    assert "EventID" in result.error_message


def test_unsupported_task_event_cannot_fall_back_to_an_invented_raw_field():
    result = convert(4688, {"TaskExecCommand": "launch.exe"})
    assert not result.success and not result.query
    assert "TaskExecCommand" in result.error_message
