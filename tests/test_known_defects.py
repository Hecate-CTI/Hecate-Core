"""One strict xfail per confirmed defect in the plan to reach a functional state.

Each test states the behavior wanted. When a fix lands the test passes, strict
xfail turns that into a failure, and the mark must be removed with the fix.
``raises=AssertionError`` keeps a broken test from passing as a known defect.
D14 and D15 are in Hecate-Runner's tests/test_known_defects.py.
"""

from types import SimpleNamespace
from typing import Any, Dict, Optional

import pytest
import yaml
from click.testing import CliRunner

from hecate_agent import api
from hecate_agent.agents.base import AgentResult
from hecate_agent.agents.llm.hypothesis_generator import HypothesisGenerationOutput, score_hypothesis_rubric
from hecate_agent.agents.llm.sigma_generator import (
    SigmaGenerationInput,
    SigmaGenerationOutput,
    SigmaGeneratorAgent,
    SigmaRule,
)
from hecate_agent.core.behavior_extraction import report_passages
from hecate_agent.core.publish_check import _check_rule
from hecate_agent.core.query_literals import ungrounded_value
from hecate_agent.core.query_validator import QueryValidator
from hecate_agent.core.sigma_transpiler import PYSIGMA_AVAILABLE, SigmaTranspiler

pytestmark = pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="Needs the pySigma backends")


def defect(number: str, reason: str) -> pytest.MarkDecorator:
    return pytest.mark.xfail(strict=True, raises=AssertionError, reason=f"{number}: {reason}")


def sigma(category: str, selection: Dict[str, Any], product: Optional[str] = None, condition: str = "selection") -> str:
    source = {"category": category, **({"product": product} if product else {})}
    return yaml.safe_dump(
        {"title": "Probe rule", "logsource": source, "detection": {"selection": selection, "condition": condition}}
    )


def convert(rule: str) -> Dict[str, Any]:
    return SigmaTranspiler().transpile(rule)


COUNT_RULE = sigma("process_creation", {"Image|endswith": "\\cmd.exe"}, "windows", "selection | count() > 25")


def test_d1_a_pipe_aggregation_is_rejected_when_the_rule_is_built():
    raw = {"logsource_category": "process_creation", "title": "Burst of shells", **yaml.safe_load(COUNT_RULE)}
    rule, problem = SigmaGeneratorAgent(llm_enabled=False)._build_rule(
        raw, SigmaGenerationInput(hypothesis="Shells start in bursts", platforms=["Windows"])
    )
    assert rule is None and problem


@defect("D2", "generation reports success with no warning when every conversion fails")
def test_d2_generation_reports_a_rule_no_target_can_convert(tmp_path, monkeypatch):
    output = SigmaGenerationOutput(rules=[SigmaRule("process_creation", "Burst of shells", COUNT_RULE)])
    agent = SimpleNamespace(execute=lambda _: AgentResult(True, output))
    monkeypatch.setattr(api, "SigmaGeneratorAgent", lambda **_: agent)
    result, _, metadata = api.generate_sigma_with_metrics({"hypothesis": "Shells start in bursts"}, out_dir=tmp_path)
    assert not metadata["success"] or metadata["warnings"] or result.rejected


@defect("D3", "publish_check ignores conversions that raise")
def test_d3_publish_check_blocks_a_rule_that_does_not_convert():
    # Elastic has no mapping for this field on Linux, so conversion raises.
    rule = sigma("process_creation", {"Image|endswith": "/sh", "LogonId": "0x3e7"}, "linux")
    assert any(finding.severity == "block" for finding in _check_rule("rule.yml", rule))


@defect("D4", "the query validator accepts text that is not a query")
def test_d4_the_validator_rejects_nonsense():
    nonsense = {
        "sentinel_kql": "hello world",
        "rapid7_leql": "where(AND OR nofield ~~ 3)",
        "elastic_eql": 'process where and or (Image == "x")',
    }
    assert [t for t, query in nonsense.items() if QueryValidator().validate(t, query).is_valid] == []


@defect("D5", "an unknown Sigma field is copied into the query and counted as success")
def test_d5_an_unmapped_field_is_not_a_successful_conversion():
    results = convert(sigma("process_creation", {"NotARealField": "x"}, "windows"))
    assert [target for target, result in results.items() if result.success] == []


@defect("D6", "a rule that names no OS is scoped to Windows")
def test_d6_a_rule_without_an_os_is_not_scoped_to_windows():
    results = convert(sigma("dns_query", {"QueryName": "updates.contoso-cdn.net"}))
    scoped = [
        t for t, r in results.items() if "event_platform=/^win" in (r.query or "").lower() or '"windows"' in (r.query or "")
    ]
    assert scoped == []


@defect("D7", "promote writes the hunt's query as comments or under another language's name")
def test_d7_promote_never_exports_a_rule_or_query_that_cannot_run(tmp_path, monkeypatch):
    from hecate_agent.commands.demo import demo
    from hecate_agent.commands.hunt import hunt

    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(demo, ["init"]).exit_code == 0
    for output in ("sigma", "kql"):
        runner.invoke(hunt, ["promote", "--hunt", "H-0001", "--output", output])
    problems = []
    rule, kql = tmp_path / "detections" / "H-0001.yml", tmp_path / "queries" / "H-0001.kql"
    if rule.exists() and not any(r.success for r in convert(rule.read_text(encoding="utf-8")).values()):
        problems.append("the Sigma rule converts for no target")
    # The demo hunt's stored query is SPL.
    if kql.exists() and "index=sysmon" in kql.read_text(encoding="utf-8"):
        problems.append("the KQL file holds SPL")
    assert problems == []


@defect("D8", "a sentence ending in a colon excludes everything after it")
def test_d8_a_colon_sentence_does_not_exclude_later_paragraphs():
    text = "The other servers showed no related activity:\nEach was hosted separately.\n\nThe actor deleted the event logs.\n"
    reasons = {passage.text: reason for passage, reason in report_passages(text)}
    assert reasons["The actor deleted the event logs."] == ""


@defect("D9", "ordinary parent processes are rejected once any artifact is verified")
def test_d9_a_server_process_the_evidence_supports_is_grounded():
    cases = {
        "/redis-server": "Redis wrote the cron file.",
        "\\w3wp.exe": "The IIS worker process started a command shell.",
        "\\java.exe": "The Java application server started a command shell.",
        "\\node.exe": "The Node.js process started a command shell.",
    }
    rejected = []
    for parent, evidence in cases.items():
        literals = [{"sigma": "stage-one.bin", "evidence": evidence, "match": "exact"}]
        rejected.append(ungrounded_value({"selection": {"ParentImage|endswith": parent}, "condition": "selection"}, literals))
    assert not any(rejected)


@defect("D10", "report text in the rule prompt stops at 2,000 characters")
def test_d10_the_prompt_carries_evidence_from_late_in_the_report():
    late = "The loader registered a scheduled task named QuarterlySync."
    report = "\n".join(["The report gives background on the campaign."] * 100 + [late])
    prompt = SigmaGeneratorAgent(llm_enabled=False)._build_prompt(
        SigmaGenerationInput(hypothesis="A loader persists", threat_intel=report, platforms=["Windows"]), "process_creation"
    )
    assert late in prompt


@defect("D11", "validation returns only the first problem")
def test_d11_validation_returns_every_problem():
    digest = "ab" * 32
    raw = {
        "logsource_category": "process_creation",
        "title": "Two invented values",
        "detection": {
            "selection": {"DestinationIp": "203.0.113.9", "Hashes|contains": f"SHA256={digest}"},
            "condition": "selection",
        },
    }
    _, problem = SigmaGeneratorAgent(llm_enabled=False)._build_rule(
        raw, SigmaGenerationInput(hypothesis="A loader runs", platforms=["Windows"])
    )
    assert "203.0.113.9" in str(problem) and digest in str(problem)


@defect("D12", "the hypothesis rubric only checks that fields are filled in")
def test_d12_a_hypothesis_about_nothing_huntable_is_not_a_go():
    output = HypothesisGenerationOutput(
        hypothesis="Bananas ripen faster in warm kitchens",
        justification="Fruit bowls are popular",
        mitre_techniques=["T1059"],
        data_sources=["fruit bowl"],
        expected_observables=["yellow peel"],
        known_false_positives=["plantains"],
        time_range_suggestion="7 days",
        behavior="ripening",
        falsification_criteria="the bananas stay green",
    )
    assert score_hypothesis_rubric(output)["verdict"] != "GO"


@defect("D13", "correlation rules break Elastic scoping and crash every other target")
def test_d13_a_correlation_rule_converts_or_is_refused_clearly():
    base = {"name": "shell", **yaml.safe_load(sigma("process_creation", {"Image|endswith": "\\cmd.exe"}, "windows"))}
    burst = {
        "title": "Burst of shells",
        "correlation": {
            "type": "event_count",
            "rules": ["shell"],
            "group-by": ["User"],
            "timespan": "5m",
            "condition": {"gte": 25},
        },
    }
    errors = {t: r.error_message or "" for t, r in convert(yaml.safe_dump_all([base, burst])).items()}
    assert {t: e for t, e in errors.items() if "has no attribute" in e or "Mismatched delimiter" in e} == {}
