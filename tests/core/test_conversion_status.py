"""A rule is accepted only once it converts, and every failed target is reported."""

import json
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from hecate_agent import api
from hecate_agent.agents.base import AgentResult
from hecate_agent.agents.llm.sigma_generator import (
    SigmaGenerationInput,
    SigmaGenerationOutput,
    SigmaGeneratorAgent,
    SigmaRule,
)
from hecate_agent.core.sigma_transpiler import (
    PYSIGMA_AVAILABLE,
    SigmaTranspiler,
    TranspiledQuery,
    required_conversion_problem,
)

pytestmark = pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="Needs the pySigma backends")


def rule_yaml(selection, product="windows", title="Renamed shell"):
    return yaml.safe_dump(
        {
            "title": title,
            "logsource": {"category": "process_creation", "product": product},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )


PARTIAL = rule_yaml({"Image|endswith": "\\cmd.exe", "OriginalFileName": "Cmd.Exe"})
# Elastic has no Linux mapping for LogonId. CrowdStrike and Splunk still give a query.
NO_ELASTIC = rule_yaml({"Image|endswith": "/sh", "LogonId": "0x3e7"}, "linux", "Shell with an odd logon")


def query(status="", **kwargs):
    return TranspiledQuery("elastic_eql", "Elastic", "eql", ".eql", kwargs.pop("query", None), status=status, **kwargs)


def test_success_and_status_always_agree():
    assert query(success=True).status == "ok"
    assert query().status == "error"
    assert query("ok").success
    assert not query("unmapped_fields", success=True).success


def test_each_failed_target_says_why():
    partial = SigmaTranspiler().transpile(PARTIAL)
    assert partial["elastic_eql"].status == "ok"
    assert partial["sentinelone_s1ql"].status == "unmapped_fields"
    assert partial["sentinelone_s1ql"].unmapped_fields == ["OriginalFileName"]
    assert SigmaTranspiler().transpile(NO_ELASTIC)["elastic_eql"].status == "unmapped_fields"


@pytest.mark.parametrize("target", ["sentinelone_s1ql", "sentinel_kql"])
def test_a_failure_never_names_a_field_from_an_earlier_rule(target):
    SigmaTranspiler().transpile(rule_yaml({"EarlierField": "x"}), [target])
    result = SigmaTranspiler().transpile(rule_yaml({"LaterField": "x"}), [target])[target]
    assert result.unmapped_fields == ["LaterField"]
    assert "EarlierField" not in result.error_message


def test_a_crash_is_an_error_and_not_an_unsupported_rule(monkeypatch):
    def crash(self, raw, target):
        raise AttributeError("backend bug")

    monkeypatch.setattr(SigmaTranspiler, "_transpile_single_target", crash)
    SigmaTranspiler.clear_cache()
    assert SigmaTranspiler().transpile(PARTIAL, ["elastic_eql"])["elastic_eql"].status == "error"


def test_one_required_target_is_enough_and_a_missing_one_is_not():
    results = {"elastic_eql": query("ok", query="any where true")}
    assert required_conversion_problem(results, ["elastic_eql", "splunk_spl"]) is None
    assert "not converted" in required_conversion_problem(results, ["splunk_spl"])


def generate(monkeypatch, tmp_path, *rules, **payload):
    output = SigmaGenerationOutput(rules=[SigmaRule("process_creation", yaml.safe_load(r)["title"], r) for r in rules])
    agent = SimpleNamespace(execute=lambda _: AgentResult(True, output))
    monkeypatch.setattr(api, "SigmaGeneratorAgent", lambda **_: agent)
    return api.generate_sigma_with_metrics({"hypothesis": "A loader starts a shell", **payload}, out_dir=tmp_path)


def test_a_partly_converted_rule_is_kept_and_its_failures_are_reported(monkeypatch, tmp_path):
    output, files, metadata = generate(monkeypatch, tmp_path, PARTIAL, NO_ELASTIC)
    assert [rule.title for rule in output.rules] == ["Renamed shell"]
    assert any("Shell with an odd logon" in reason and "elastic_eql (unmapped_fields)" in reason for reason in output.rejected)
    assert any("Renamed shell" in warning and "sentinelone_s1ql" in warning for warning in metadata["warnings"])
    (kept,) = metadata["conversions"]
    assert kept["targets"]["elastic_eql"]["status"] == "ok"
    assert kept["targets"]["sentinelone_s1ql"]["status"] == "unmapped_fields"
    assert ".eql" in {file.suffix for file in files} and ".s1ql" not in {file.suffix for file in files}


def test_the_caller_chooses_the_required_targets(monkeypatch, tmp_path):
    output, _, metadata = generate(monkeypatch, tmp_path, NO_ELASTIC, targets=["splunk_spl"])
    assert metadata["success"] and len(output.rules) == 1


def test_a_failed_conversion_is_returned_to_the_model_for_the_retry(monkeypatch):
    agent = SigmaGeneratorAgent(llm_enabled=True)
    monkeypatch.setattr(
        "hecate_agent.agents.llm.sigma_generator._convert", lambda *_: ({}, "converts for no required target: elastic_eql")
    )
    feedback = []

    def reply(prompt, validate, **_):
        text = json.dumps(
            {
                "rules": [
                    {
                        "logsource_category": "process_creation",
                        "title": "Word starts a shell",
                        "detection": {
                            "selection": {"ParentImage|endswith": "\\winword.exe", "Image|endswith": "\\cmd.exe"},
                            "condition": "selection",
                        },
                    }
                ]
            }
        )
        feedback.append(validate(text))
        return text

    monkeypatch.setattr(agent, "_call_llm_with_retry", reply)
    rule, problems, _ = agent._generate_for_logsource(
        SigmaGenerationInput(hypothesis="Word starts a shell", platforms=["Windows"]), "process_creation"
    )
    assert rule is None and problems
    assert "converts for no required target" in feedback[0]


def test_the_cli_uses_the_same_gate_and_writes_the_queries(monkeypatch, tmp_path):
    from hecate_agent.commands.agent import agent as agent_group

    output = SigmaGenerationOutput(
        rules=[SigmaRule("process_creation", yaml.safe_load(r)["title"], r) for r in (PARTIAL, NO_ELASTIC)]
    )
    stub = SimpleNamespace(execute=lambda _: AgentResult(True, output))
    monkeypatch.setattr(api, "SigmaGeneratorAgent", lambda **_: stub)
    source = tmp_path / "in.json"
    source.write_text(json.dumps({"hypothesis": "A loader starts a shell"}))
    result = CliRunner().invoke(
        agent_group, ["run", "sigma-generator", "--input-json", str(source), "--out-dir", str(tmp_path / "rules")]
    )
    assert result.exit_code == 0, result.output
    assert sorted(p.suffix for p in (tmp_path / "rules").iterdir() if p.suffix in {".yml", ".eql", ".s1ql"}) == [
        ".eql",
        ".yml",
    ]


def test_rules_converted_in_threads_match_rules_converted_alone():
    """pySigma keeps state per conversion; the generator converts from worker threads.

    Sharing it lost good rules and once returned a query without its table.
    """
    import sys
    from concurrent.futures import ThreadPoolExecutor

    rules = [rule_yaml({"Image|endswith": f"\\p{i}.exe", "CommandLine|contains": f"arg{i}"}) for i in range(24)]

    def convert(text):
        return {t: (q.status, q.query, q.error_message) for t, q in SigmaTranspiler().transpile(text).items()}

    SigmaTranspiler.clear_cache()
    alone = [convert(text) for text in rules]
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        SigmaTranspiler.clear_cache()
        with ThreadPoolExecutor(6) as pool:
            assert list(pool.map(convert, rules)) == alone
    finally:
        sys.setswitchinterval(interval)
