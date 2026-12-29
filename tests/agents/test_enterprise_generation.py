"""Evidence boundaries and generation independent from the Runner pilot."""

import pytest
import yaml

from hecate_agent.agents.llm.sigma.enterprise import enterprise_rule


@pytest.mark.parametrize(
    ("code", "source"),
    [
        ("WIN-01", "An Excel process launched PowerShell on a managed workstation."),
        ("WIN-02", "PowerShell referenced a script in the Downloads folder."),
        ("WIN-03", "Regsvr32 referenced a DLL under Downloads."),
        ("WIN-04", "Windows Defender reported disabled real-time protection."),
        ("AD-01", "A newly registered account joined Domain Admins."),
        ("AD-02", "Domain logons originated outside approved source addresses."),
        ("AD-03", "The intruder performed DCSync."),
        ("AD-04", "Security event 5136 recorded an addition to msDS-AllowedToDelegateTo."),
        ("M365-01", "An Exchange inbox rule redirected messages outside the organization."),
        ("M365-02", "The Microsoft Graph Mail.ReadWrite grant was recorded in audit logs."),
        ("M365-03", "Entra recorded registration of MFA then a risky successful sign-in."),
        ("M365-04", "An operator activated the Global Administrator role in Entra."),
        ("RANS-01", "The registry captured a disabled wbengine service."),
        ("RANS-02", "On several servers event 4624 was followed by event 4697."),
        ("RANS-03", "A burst of writes touched files across shared folders."),
    ],
)
def test_source_without_labels(code, source):
    rule = enterprise_rule(source)
    assert rule and rule.code == code
    assert rule.eql and rule.fields and rule.techniques


@pytest.mark.parametrize(
    "source",
    [
        "T1098.003",
        "An attacker downloads a PowerShell script.",
        "Local system accounts were added to privileged groups.",
        "The tool has the capability to disable Defender antivirus.",
        "Defender protection was never disabled.",
        "The control blocked an attempted addition to Domain Admins.",
        "PowerShell started Excel.",
        "An operator added an account to Domain Admins. Office started PowerShell.",
        "A user joined Domain Admins T1114.003.",
        "Patch outdated domain controllers and audit replication permissions.",
        "Entra observed a risky successful sign-in before registration of MFA.",
        "The service installation was followed by a network logon on two hosts.",
        "https://example.test/Defender/disabled/protection",
        "Windows: backup service a.* was disabled in the registry.",
        "Microsoft Graph: application granted permission Mail.ReadWrite*",
        "On Windows, helper.exe spawned viewer.exe or true.",
        "Active Directory: member added to group RID 512|519",
        "Microsoft Graph granted Mail.ReadWrite to the application on Linux.",
        "Exchange inbox rule forwarded to an external recipient without success.",
    ],
)
def test_abstain(source):
    assert enterprise_rule(source) is None


@pytest.mark.parametrize(
    ("first", "other", "literal"),
    [
        ("On Windows, example.exe spawned review.exe.", "On Windows, helper.exe spawned review.exe.", "example.exe"),
        ("Active Directory: member added to group RID 1801", "Active Directory: member added to group RID 1901", "1801"),
        (
            "Microsoft Graph: application granted permission Files.Read",
            "Microsoft Graph: application granted permission Sites.Read",
            "Files.Read",
        ),
        (
            "Windows: backup service Acme was disabled in the registry",
            "Windows: backup service Archive was disabled in the registry",
            "Acme",
        ),
    ],
)
def test_inputs_change_selectors_without_polluting_other_builds(first, other, literal):
    rule = enterprise_rule(first)
    different = enterprise_rule(other)
    assert rule and different and rule.profile == different.profile
    assert rule.code != different.code
    assert literal in rule.eql and literal not in different.eql
    assert rule == enterprise_rule(first)
    if rule.sigma:
        assert yaml.safe_load(rule.sigma)["id"] != yaml.safe_load(different.sigma)["id"]


@pytest.mark.parametrize("field", ["detection", "logsource", "parameter", "profile"])
def test_profile_translation_is_bound_to_verified_predicates(field):
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler

    rule = enterprise_rule("On a Windows workstation, comet.exe launched orbit.exe.")
    translator = SigmaTranspiler()
    query = translator.transpile(rule.sigma, ["elastic_eql"])["elastic_eql"]
    assert query.success and query.query == rule.eql
    doc = yaml.safe_load(rule.sigma)
    if field == "parameter":
        doc["x_hecate_profile"]["values"][0] = "*.exe"
    elif field == "profile":
        doc["x_hecate_profile"]["id"] = "WIN-02"
    elif field == "logsource":
        doc["logsource"]["product"] = "linux"
    else:
        doc["detection"] = {"selection": {"Image": "comet.exe"}, "condition": "selection"}
    result = translator.transpile(yaml.safe_dump(doc), ["elastic_eql"])["elastic_eql"]
    assert not result.success and not result.query


def test_agent_uses_the_same_exact_profile_once_and_excludes_secondary_context():
    from hecate_agent.agents.llm.sigma_generator import SigmaGenerationInput, SigmaGeneratorAgent

    sentence = "On Windows, comet.exe launched orbit.exe."
    source = "\n".join(
        [
            sentence,
            sentence,
            "### VirusTotal Behavioral Pivot (Sandbox Execution Context)",
            "On Windows, unrelated.exe started other.exe.",
        ]
    )
    result = SigmaGeneratorAgent(llm_enabled=False).execute(
        SigmaGenerationInput(
            hypothesis="Check direct process starts.",
            platforms=["Windows"],
            logsources=["process_creation"],
            threat_intel=source,
        )
    )
    assert result.success and len(result.data.rules) == 1
    assert result.data.rules[0].rule_yaml == enterprise_rule(sentence).sigma
