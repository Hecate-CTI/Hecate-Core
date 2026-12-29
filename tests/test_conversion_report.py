"""The conversion report states what happened to every rule on every target."""

import importlib.util
import json
from pathlib import Path

import pytest

RULE = """title: Shell
logsource: {category: process_creation, product: windows}
detection:
  selection: {Image|endswith: '\\cmd.exe', NotARealField: x}
  condition: selection
"""


@pytest.fixture(scope="module")
def report():
    path = Path(__file__).parents[1] / "scripts" / "conversion_report.py"
    spec = importlib.util.spec_from_file_location("conversion_report", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_target_gets_a_row_with_its_error_or_raw_fields(report, tmp_path, capsys):
    (tmp_path / "rule.yml").write_text(RULE)
    out = tmp_path / "report.json"
    assert report.main([str(tmp_path), "--json", str(out)]) == 0
    rows = {row["target"]: row for row in json.loads(out.read_text())["rows"]}
    assert list(rows) == report.TARGETS
    assert not rows["sentinel_kql"]["converted"] and "NotARealField" in rows["sentinel_kql"]["error"]
    assert rows["rapid7_leql"]["unmapped_fields"] == ["NotARealField"]
    assert rows["elastic_eql"]["event_data_fields"] == ["winlog.event_data.NotARealField"]
    assert rows["elastic_eql"]["os_scope"] == "windows" and not rows["elastic_eql"]["os_added"]
    assert "sentinel_kql" in capsys.readouterr().out


def test_only_a_real_parser_can_call_a_query_parsed(report):
    rule = """title: T
logsource: {category: process_creation, product: windows}
detection:
  s: {Image|endswith: /cmd.exe}
  condition: s
"""
    rows = {row["target"]: row["parsed"] for row in report.report_rule("rule", rule, report.SigmaTranspiler())}
    assert rows["splunk_spl"] == "unverified"
    pytest.importorskip("eql")
    assert rows["elastic_eql"] == "ok"


def test_field_names_inside_values_are_not_unmapped_fields(report):
    assert report.unmapped_fields('process.name:"Image"', ["Image"], "elastic_eql", "process_creation") == []
    assert report.unmapped_fields('"cs-host"="x"', ["cs-host"], "splunk_spl", "proxy") == ["cs-host"]


def test_an_unreadable_rule_is_reported_and_fails_the_run(report, tmp_path, capsys):
    (tmp_path / "bad.yml").write_text("just text")
    assert report.main([str(tmp_path)]) == 1
    assert "bad.yml" in capsys.readouterr().err
