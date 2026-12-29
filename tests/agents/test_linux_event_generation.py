"""Source routing, native event semantics and non-Elastic rejection."""

import pytest
import yaml

from hecate_agent.agents.llm.sigma.linux_events import linux_event
from hecate_agent.agents.llm.sigma_generator import SigmaGenerationInput, SigmaGeneratorAgent
from hecate_agent.core.sigma_transpiler import SigmaTranspiler


@pytest.mark.parametrize(
    "technique,evidence",
    [
        ("T1098.004", "file changes to /root/.ssh/authorized_keys"),
        ("T1053.003", "cron file creation"),
        ("T1505.003", "nginx process with direct shell child"),
        ("T1543.002", "systemd service file changes"),
        ("T1548.003", "file writes to /etc/sudoers"),
        ("T1546.004", "file change in .bashrc"),
        ("T1574.006", "file change to /etc/ld.so.preload"),
        ("T1685.006", "file deletion of /var/log/secure"),
    ],
)
def test_linux_scope(technique, evidence):
    text = f"Linux {technique} {evidence}"
    result = SigmaGeneratorAgent(llm_enabled=False).execute(
        SigmaGenerationInput(threat_intel=text, hypothesis="Review this change", platforms=["Linux"], techniques=[technique])
    )
    assert result.success, result.error
    (rule,) = result.data.rules
    doc = yaml.safe_load(rule.rule_yaml)
    assert doc["tags"] == ["attack." + technique.lower()]
    assert doc["logsource"]["product"] == "linux"
    translations = SigmaTranspiler().transpile(rule.rule_yaml)
    assert [k for k, v in translations.items() if v.success] == ["elastic_eql"]
    q = translations["elastic_eql"].query
    assert 'host.os.type:"linux"' in q and 'host.id regex ".+"' in q
    if technique == "T1505.003":
        assert 'event.type regex "start"' in q and "process.parent.executable regex " in q
    else:
        assert 'file.type regex "file"' in q
        assert ('event.type regex "deletion"' if technique == "T1685.006" else 'event.type regex "(creation|change)"') in q


@pytest.mark.parametrize(
    "text",
    [
        "Linux T1098.004",
        "Linux T1098.004 file deletion /root/.ssh/authorized_keys",
        "Windows Linux T1098.004 file changes /root/.ssh/authorized_keys",
        "Linux T1098.004 T1053.003 file writes /root/.ssh/authorized_keys",
        "Linux T1098.004 no file changes to authorized_keys",
        "Linux T1505.003 web server",
        "Linux T1505.003 nginx worker process started",
        "Linux T1685.006 file changes to /var/log/auth.log",
    ],
)
def test_missing_or_conflicting_evidence(text):
    assert linux_event(text) is None


def test_model_cannot_create_a_match():
    text = "Linux T1098.004 file changes to /home/user/.ssh/authorized_keys"
    for evidence, platform, technique in [
        ("news", "Linux", "T1098.004"),
        (text, "Windows", "T1098.004"),
        (text, "Linux", "T1053.003"),
    ]:
        result = SigmaGeneratorAgent(llm_enabled=False).execute(
            SigmaGenerationInput(hypothesis=text, threat_intel=evidence, platforms=[platform], techniques=[technique])
        )
        assert not result.success


@pytest.fixture
def linux_catalog(monkeypatch):
    from hecate_agent.core import attack_matrix

    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: True)
    monkeypatch.setattr(
        attack_matrix,
        "get_technique",
        lambda tid: {"platforms": ["Linux"]} if tid in {"T1059.004", "T1037.004", "T1098.004"} else None,
    )
    monkeypatch.setattr(attack_matrix, "get_superseding_technique_id", lambda tid: None)


@pytest.mark.parametrize(
    "brief,excerpt",
    [
        ("Linux T1037.004 file write /etc/rc.local", "On Linux, the file /etc/rc.local was modified (T1037.004)."),
        ("Linux T1059.004 process start /opt/worker -> /bin/dash", "On Linux, /opt/worker spawned /bin/dash (T1059.004)."),
    ],
)
def test_source_and_operator_forms_compile_identically(linux_catalog, brief, excerpt):
    event = linux_event(excerpt)
    assert event and event.paths and event == linux_event(brief)


@pytest.mark.parametrize(
    "text",
    [
        "Linux T9999.001 file write /etc/rc.local",
        "Linux T1037.004 file write /etc/../rc.local",
        "Linux T1037.004 file write /etc/.*",
        "Linux T1059.004 process start /opt/worker",
        "On Linux, /opt/worker never spawned /bin/dash (T1059.004).",
        "Review Linux cron and sudoers file changes for T1053.003",
        "Review Linux cron file deletions and changes for T1053.003",
    ],
)
def test_ambiguous_or_unsafe_inputs(linux_catalog, text):
    assert linux_event(text) is None


def test_paths_require_current_linux_technique(monkeypatch, linux_catalog):
    from hecate_agent.core import attack_matrix

    text = "Linux T1037.004 file write /opt/config.ini"
    assert linux_event(text).selection == "/opt/config[.]ini"
    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: False)
    assert linux_event(text) is None
    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: True)
    monkeypatch.setattr(attack_matrix, "get_superseding_technique_id", lambda tid: "T9999")
    assert linux_event(text) is None
    monkeypatch.setattr(attack_matrix, "get_superseding_technique_id", lambda tid: None)
    monkeypatch.setattr(attack_matrix, "get_technique", lambda tid: {"platforms": ["Windows"]})
    assert linux_event(text) is None
