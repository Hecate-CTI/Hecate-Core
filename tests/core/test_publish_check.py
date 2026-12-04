"""The single publish check over a hunt and its Sigma rules."""

from hecate_agent.core.publish_check import evaluate_hunt

_SHELL = """
title: Node starts a shell
description: the runtime spawns a shell
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: /usr/bin/node
    CommandLine|contains: /bin/sh
  condition: selection
"""

_AUTH = """
title: Unauthenticated flow deploy
description: an unauthenticated client deploys a flow
logsource:
  category: webserver
  product: linux
detection:
  selection:
    cs-method: POST
    cs-uri-stem|contains: /flows
  condition: selection
"""

_CLEAN = """
title: Encoded PowerShell
description: powershell launched with an encoded command
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: ' -enc '
  condition: selection
"""


def test_a_parent_child_rule_written_as_one_process_blocks() -> None:
    report = evaluate_hunt("", [("node shell", _SHELL)])
    assert report.verdict == "block"
    assert any(item.check == "semantics" and "ParentImage" in item.message for item in report.blocking())


def test_an_unauthenticated_claim_with_no_auth_field_blocks() -> None:
    report = evaluate_hunt("", [("deploy", _AUTH)])
    assert report.verdict == "block"
    assert any(item.check == "auth_claim" for item in report.blocking())


def test_a_specific_process_rule_passes() -> None:
    report = evaluate_hunt("No secrets here.", [("powershell", _CLEAN)])
    assert report.verdict == "pass"
    assert report.findings == []


def test_a_credential_in_the_hunt_blocks_even_without_rules() -> None:
    report = evaluate_hunt("token AKIAIOSFODNN7EXAMPLE in the notes", [])
    assert report.verdict == "block"
    assert report.blocking()[0].check == "credential"


def test_a_rule_fenced_in_the_hunt_is_checked_when_no_files_are_passed() -> None:
    report = evaluate_hunt(f"## Rule\n```yaml\n{_AUTH}```")
    assert any(item.check == "auth_claim" for item in report.blocking())


def test_lock_hunt_with_unvalidated_check_blocks() -> None:
    hunt = """
## CHECK: Execute & Analyze
### Data Source Information
> **UNVALIDATED — not production-ready.**
- **Events Analyzed:** UNVALIDATED — 0 (no real execution)

## KEEP: Findings & Response
> **UNEXECUTED — KEEP is empty until a human closes findings after a real run.**
"""
    report = evaluate_hunt(hunt, [])
    assert report.verdict == "block"
    checks = {item.check for item in report.blocking()}
    assert "incomplete_check" in checks
    assert "incomplete_keep" in checks


def test_finished_lock_hunt_without_stubs_passes_completeness() -> None:
    hunt = """
## CHECK: Execute & Analyze
### Data Source Information
- **Index/Data Source:** `sentinel` (lab probe)
- **Time Range:** Past 1 day(s) (lab probe)
- **Events Analyzed:** 0 (lab probe: `miss`)
- **Data Quality:** Lab probe `miss` — clean sweep

## KEEP: Findings & Response
### Executive Summary
Clean miss across the lab window; no suspicious process creation matched.

### Findings
| **Finding** | **Ticket** | **Description** |
|-------------|-----------|-----------------|
| — | — | No findings; clean negative |

**True Positives:** 0
**False Positives:** 0
"""
    report = evaluate_hunt(hunt, [("powershell", _CLEAN)])
    assert report.verdict == "pass"
    assert report.findings == []


def test_a_rule_with_rejected_review_verdict_blocks() -> None:
    rejected_rule = """
title: Contradicted HTTP2 rule
description: attempts to detect network traffic despite guidance saying no signature exists
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
  condition: selection
hecate_review:
  verdict: reject
  unverified_contradiction: The rule attempts to detect exploitation through network signatures
"""
    report = evaluate_hunt("Some hunt text", [("contradicted_rule.yml", rejected_rule)])
    assert report.verdict == "block"
    blocking_checks = [item.check for item in report.blocking()]
    assert "rule_review_rejected" in blocking_checks


def test_a_rule_with_query_syntax_error_blocks(monkeypatch) -> None:
    from hecate_agent.core.query_validator import QueryValidationResult, ValidationIssue
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler, TranspiledQuery

    bad_val = QueryValidationResult(
        target="sentinel_kql",
        dialect="kql",
        query="invalid kql",
        is_valid=False,
        sanity_score=0.2,
        issues=[ValidationIssue(severity="error", code="SYNTAX_ERR", message="Unclosed delimiter '('")],
    )
    fake_res = {
        "sentinel_kql": TranspiledQuery(
            target="sentinel_kql",
            platform_name="MDE",
            dialect="kql",
            file_extension=".kql",
            query="invalid kql",
            success=False,
            validation=bad_val,
        )
    }
    monkeypatch.setattr(SigmaTranspiler, "transpile", lambda self, raw: fake_res)
    report = evaluate_hunt("Some text", [("test.yml", _CLEAN)])
    assert report.verdict == "block"
    checks = [item.check for item in report.blocking()]
    assert "query_syntax" in checks


def test_readiness_unvalidated_metadata_token_does_not_trip_incomplete_check() -> None:
    hunt = """
## CHECK: Execute & Analyze
### Data Source Information
- **Index/Data Source:** `splunk` (lab probe)
- **Time Range:** Past 1 day(s)
- **Events Analyzed:** 0 (lab probe: `miss`)
- **Data Quality:** Lab probe `miss`
- Deploy note: Live deploy blocked for H-0036: readiness=unvalidated; status=planning

## KEEP: Findings & Response
### Executive Summary
Clean miss verified.
"""
    report = evaluate_hunt(hunt, [("powershell", _CLEAN)])
    assert report.verdict == "pass"
