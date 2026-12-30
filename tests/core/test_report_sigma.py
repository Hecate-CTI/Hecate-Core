"""Sigma versions of report hunts. The model's replies are made up; the conversions are real."""

import json

import pytest
import yaml

from hecate_agent.core import data_rules, report_sigma
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse

pytest.importorskip("sigma")

ONE = {"title": "Task created", "query": 'process where process.name : "schtasks.exe"', "quote": "ran schtasks /create"}
MANY = ONE | {"query": 'sequence by host.id [process where process.name : "a"] with runs=10'}
RULE = {
    "number": 1,
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {"selection": {"Image|endswith": "\\schtasks.exe"}, "condition": "selection"},
}


class Reply(LLMProvider):
    provider_name = "test"
    model = "made-up"

    def __init__(self, *rules):
        self.rules, self.asked = list(rules), []

    def complete(self, messages, max_tokens=4096, temperature=0.7):
        self.asked.append(messages[-1]["content"])
        return LLMResponse(json.dumps({"rules": self.rules}), 1, 1, self.model, 1, 0.0)


def write(*rules, hunts=(ONE,)):
    provider = Reply(*rules)
    with data_rules.job("public"):
        return report_sigma.write_sigma(list(hunts), provider), provider


def test_a_rule_is_valid_sigma_converts_and_carries_its_source():
    (found,), _ = write(RULE)
    assert found["problem"] == ""
    rule = yaml.safe_load(found["rule"])
    assert rule["title"] == ONE["title"] and ONE["quote"] in rule["description"]
    assert rule["status"] == "experimental"
    assert "process" in found["queries"]["elastic_eql"]
    assert set(found["conversions"]) == {
        "elastic_eql", "splunk_spl", "sentinel_kql", "crowdstrike_cql", "rapid7_leql", "sentinelone_s1ql",
    }  # fmt: skip


def test_a_sequence_or_count_is_elastic_only_and_is_not_sent():
    found, provider = write(RULE | {"number": 2}, hunts=(MANY, ONE))
    assert "Elastic only" in found[0]["problem"]
    assert "with runs" not in provider.asked[0]
    assert found[1]["problem"] == ""
    only, provider = write(hunts=(MANY,))
    assert only[0]["rule"] == "" and provider.asked == []


@pytest.mark.parametrize(
    "broken",
    [
        {"detection": {"selection": {"Image": "x"}, "condition": "selection | count() > 5"}},
        {"detection": {"selection": {"AcmeField": "x"}, "condition": "selection"}},
        {"detection": {"condition": "selection"}},
        {"detection": None},
        {"logsource": "windows"},
    ],
)
def test_a_rule_that_cannot_convert_to_elastic_is_a_problem(broken):
    (found,), _ = write(RULE | broken)
    assert found["problem"]


def test_the_model_can_say_that_sigma_cannot_express_it():
    (found,), _ = write({"number": 1, "cannot": "needs a count"})
    assert found["problem"] == "the model says Sigma cannot express it: needs a count"


def test_a_private_report_is_refused_before_any_call():
    provider = Reply(RULE)
    with data_rules.job("private"), pytest.raises(data_rules.DataRuleError):
        report_sigma.write_sigma([ONE], provider)
    assert provider.asked == []
