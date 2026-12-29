"""A query is verified only by a real parser; everything else says ``unverified``."""

import builtins
import os

import pytest

from hecate_agent.core.query_validator import QueryValidator
from hecate_agent.core.sigma_transpiler import SigmaTranspiler, conversion_summary

EQL = 'process where process.name : "cmd.exe"'
RULE = """title: Test
logsource: {category: process_creation, product: windows}
detection:
  selection: {Image|endswith: '\\cmd.exe'}
  condition: selection
"""


def check(target, query):
    return QueryValidator().validate(target, query)


@pytest.fixture
def parser():
    if os.environ.get("CI"):  # CI must never skip these silently
        import eql  # noqa: F401
    return pytest.importorskip("eql")


def test_eql_is_parsed(parser):
    result = check("elastic_eql", EQL)
    assert result.is_valid and result.verification == "parsed" and result.parser.startswith("eql ")


@pytest.mark.parametrize(
    "query", ["process where process.name ==", 'process where process.name : ("a" "b")', "process where foo bar"]
)
def test_eql_that_does_not_parse_is_invalid(parser, query):
    result = check("elastic_eql", query)
    assert not result.is_valid and result.verification == "failed"


def test_without_the_parser_a_query_is_unverified(monkeypatch):
    real = builtins.__import__

    def without(name, *args, **kwargs):
        if name.split(".")[0] == "eql":
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without)
    result = check("elastic_eql", EQL)
    assert result.is_valid and result.verification == "unverified"
    assert "VALID (" not in result.summary() and "UNVERIFIED" in result.summary()


def test_a_construct_the_parser_gets_wrong_is_unverified():
    query = "sequence by host.id with maxspan=1m [process where true] with runs=3 [file where true]"
    assert check("elastic_eql", query).verification == "unverified"


def test_every_other_target_is_unverified():
    results = SigmaTranspiler().transpile(RULE)
    others = {target: item for target, item in conversion_summary(results).items() if target != "elastic_eql"}
    assert all(item["status"] == "ok" and item["verification"] == "unverified" for item in others.values()), others


@pytest.mark.parametrize(
    "target, query",
    [
        ("sentinel_kql", 'FileName =~ "a.exe"'),  # a query that lost its table
        ("sentinel_kql", "DeviceProcessEvents\n| where a == 1 and"),
        ("rapid7_leql", "where(a=1 OR)"),
        ("sentinelone_s1ql", 'EventType = "x" AND (OR a = "b")'),
    ],
)
def test_simple_checks_catch_broken_text(target, query):
    assert not check(target, query).is_valid


@pytest.mark.parametrize(
    "target, query",
    [
        ("sentinel_kql", '// note\nDeviceProcessEvents\n| where ProcessCommandLine contains "and or"'),
        ("sentinel_kql", '_Im_Dns(starttime=ago(1d))\n| where DnsQuery =~ "a"'),
        ("sentinel_kql", 'let x = 1;\nDeviceFileEvents\n| where FolderPath contains @"\\a\\b"'),
        ("rapid7_leql", "where(a=/^x or or \\/ y$/i AND NOT (b=1))"),
    ],
)
def test_simple_checks_leave_good_text_alone(target, query):
    result = check(target, query)
    assert result.is_valid, result.error_messages


def test_a_list_of_numbers_is_valid_eql(parser):
    """``like~`` takes strings only, so ``field like~ (80, 443)`` never ran."""
    rule = RULE.replace("process_creation, product: windows", "network_connection, product: freebsd")
    rule = rule.replace("Image|endswith: '\\cmd.exe'", "DestinationPort: [80, 443]")
    result = SigmaTranspiler().transpile(rule, ["elastic_eql"])["elastic_eql"]
    assert "80" in result.query and "like~" not in result.query
    assert result.verification == "parsed", result.error_message
