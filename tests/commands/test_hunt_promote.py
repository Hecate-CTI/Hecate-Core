"""``hunt promote --output`` exports the hunt's stored Sigma rule and never a relabelled query."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from hecate_agent.commands.demo import demo
from hecate_agent.commands.hunt import hunt

RULE = """title: Office starts a shell
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: \\winword.exe
    Image|endswith: \\cmd.exe
  condition: selection
"""


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(demo, ["init"]).exit_code == 0
    return tmp_path


def store(workspace: Path, text: str = RULE, name: str = "rule.yml") -> None:
    folder = workspace / "queries" / "H-0001"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text)


def promote(*args: str):
    return CliRunner().invoke(hunt, ["promote", "--hunt", "H-0001", "--output", *args])


def test_sigma_export_is_the_stored_rule(workspace):
    store(workspace)
    result = promote("sigma")
    assert result.exit_code == 0, result.output
    assert (workspace / "detections" / "H-0001.yml").read_text() == RULE


def test_spl_and_kql_exports_are_conversions_of_it(workspace):
    store(workspace)
    assert promote("spl").exit_code == 0
    assert promote("kql").exit_code == 0
    assert "winword.exe" in (workspace / "queries" / "H-0001.spl").read_text()
    kql = (workspace / "queries" / "H-0001.kql").read_text()
    assert "DeviceProcessEvents" in kql and "index=" not in kql


def test_a_rule_embedded_in_the_check_section_is_used(workspace):
    (path,) = workspace.rglob("H-0001.md")
    text = path.read_text()
    assert "\n## Check" in text
    path.write_text(text.replace("\n## Check", f"\n## Check\n\n```yaml\n{RULE}```\n", 1))
    assert promote("sigma").exit_code == 0
    assert "Office starts a shell" in (workspace / "detections" / "H-0001.yml").read_text()


@pytest.mark.parametrize("output", ["sigma", "spl", "kql"])
def test_without_a_stored_rule_it_stops_and_writes_nothing(workspace, output):
    """With no rule, the demo hunt has only an SPL query, which used to be exported as KQL."""
    (workspace / "detections" / "H-0001.yml").unlink()
    result = promote(output)
    assert result.exit_code == 1
    assert "no stored Sigma rule" in " ".join(result.output.split())
    assert not (workspace / "detections" / "H-0001.yml").exists()
    assert not list((workspace / "queries").glob("H-0001.*"))


def test_the_rule_the_hunt_links_to_survives_its_own_export(workspace):
    """Export used to replace this rule with an empty one."""
    linked = workspace / "detections" / "H-0001.yml"
    before = linked.read_text()
    assert promote("sigma").exit_code == 0
    assert linked.read_text() == before


def test_a_linked_file_outside_the_workspace_is_not_read(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "rule.yml"
    outside.write_text(RULE)
    (path,) = workspace.rglob("H-0001.md")
    path.write_text(path.read_text().replace("detection_rule: detections/H-0001.yml", f"detection_rule: {outside.as_posix()}"))
    assert promote("sigma").exit_code == 1


def test_a_rule_that_does_not_convert_is_refused(workspace):
    store(workspace, RULE.replace("condition: selection", "condition: selection | count() > 5"))
    result = promote("kql")
    assert result.exit_code == 1 and "does not convert" in " ".join(result.output.split())
    assert not (workspace / "queries" / "H-0001.kql").exists()


def test_a_rejected_rule_is_refused(workspace):
    store(workspace, RULE + "hecate_review: {verdict: reject}\n")
    assert promote("sigma").exit_code == 1


def test_the_index_picks_a_rule_and_must_exist(workspace):
    store(workspace)
    store(workspace, RULE.replace("cmd.exe", "powershell.exe"), "second.yml")
    dest = workspace / "out" / "rule.yml"
    assert promote("sigma", "--query-index", "2", "--out", str(dest)).exit_code == 0
    assert "powershell.exe" in dest.read_text()
    assert promote("sigma", "--query-index", "3").exit_code == 1
