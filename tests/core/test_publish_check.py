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


def test_duplicate_values_and_string_boolean_block() -> None:
    dup_rule = """
title: Duplicate Child Executables
description: Detects suspicious child processes.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\\FortiVRS.exe'
    Image|endswith:
      - '\\python.exe'
      - '\\python3.exe'
      - '\\python.exe'
  condition: selection
"""
    report = evaluate_hunt("", [("dup.yml", dup_rule)])
    assert report.verdict == "block"
    assert any(item.check == "duplicate_values" for item in report.blocking())

    str_bool_rule = """
title: WSL Container Outbound Connection
description: Detects outbound connections from wslc.exe.
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Image|endswith: '\\wslc.exe'
    Initiated: 'true'
  condition: selection
"""
    report = evaluate_hunt("", [("bool.yml", str_bool_rule)])
    assert report.verdict == "block"
    assert any(item.check == "field_type" and "boolean" in item.message for item in report.blocking())

    case_dup = dup_rule.replace("'\\python.exe'\n      - '\\python3.exe'\n      - '\\python.exe'", "'%3b'\n      - '%3B'")
    r_case = evaluate_hunt("", [("casedup.yml", case_dup)])
    assert r_case.verdict == "review"
    assert any(item.check == "duplicate_values" and "case-insensitive" in item.message for item in r_case.findings)

    cased = case_dup.replace("Image|endswith:", "Image|endswith|cased:")
    assert evaluate_hunt("", [("cased.yml", cased)]).verdict == "pass"


def test_sc_status_alone_does_not_satisfy_unauthenticated_claim() -> None:
    rule = """
title: Unauthenticated HTTP Requests to NetScaler Gateway
description: Detects unauthenticated requests resulting in server errors.
logsource:
  category: webserver
detection:
  selection_uri:
    cs-uri-stem|contains: /vpn/
  selection_status:
    sc-status:
      - 500
      - 503
  condition: selection_uri and selection_status
"""
    report = evaluate_hunt("", [("netscaler.yml", rule)])
    assert report.verdict == "block"
    assert any(item.check == "auth_claim" for item in report.blocking())


def test_bad_reference_draft_title_cross_os_and_file_delete_block() -> None:
    bad_ref = """
title: Browser Spawning Shell Utilities
description: Detects macOS Chrome spawning shell utilities.
references:
  - https://unit42.paloaltonetworks.com/wp-content/uploads/2026/11/06_Malware_Category_1920x900-8.jpg
logsource:
  category: process_creation
  product: macos
detection:
  selection:
    ParentImage|contains: Google Chrome
    Image|endswith: /sh
  condition: selection
"""
    r_ref = evaluate_hunt("", [("ref.yml", bad_ref)])
    assert r_ref.verdict == "block"
    assert any(item.check == "rule_quality" and "image/media" in item.message for item in r_ref.blocking())

    cross_os = """
title: Browser Spawning Scripting Interpreter
description: Detects Chrome spawning PowerShell or wscript as child processes.
references:
  - https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/
logsource:
  category: process_creation
  product: macos
detection:
  selection:
    ParentImage|contains: Google Chrome
    Image|endswith: /sh
  condition: selection
"""
    r_os = evaluate_hunt("", [("os.yml", cross_os)])
    assert r_os.verdict == "block"
    assert any(item.check == "semantics" and "Windows-only" in item.message for item in r_os.blocking())

    file_del = """
title: Web Server Process Deleting WordPress Config
description: Detects deletion of wp-config.php.
logsource:
  category: file_event
  product: linux
detection:
  selection:
    Image|endswith: /php-fpm
    TargetFilename|endswith: /wp-config.php
  condition: selection
"""
    r_del = evaluate_hunt("", [("del.yml", file_del)])
    assert r_del.verdict == "block"
    assert any(item.check == "semantics" and "file deletion" in item.message for item in r_del.blocking())

    draft_hunt = "# H-0048: DRAFT - Automated Hunt Draft\n## CHECK:\nDone.\n## KEEP:\nDone.\n"
    r_draft = evaluate_hunt(draft_hunt, [])
    assert r_draft.verdict == "block"
    assert any("Automated Hunt Draft" in item.message for item in r_draft.blocking())


def test_broad_high_severity_network_rules_warn_review_while_medium_passes() -> None:
    broad_curl = """
title: NetScaler Outbound Utility Connection
description: Detects outbound connections from curl or fetch.
logsource:
  category: network_connection
  product: freebsd
detection:
  selection_proc:
    Image|endswith:
      - /nsppe
      - /curl
      - /fetch
    Initiated: true
  selection_port:
    DestinationPort:
      - 80
      - 443
  condition: selection_proc and selection_port
level: high
"""
    report = evaluate_hunt("", [("curl.yml", broad_curl)])
    assert report.verdict == "review"
    assert any(item.check == "breadth" and "generic client" in item.message for item in report.findings)

    medium_curl = broad_curl.replace("level: high", "level: medium")
    assert evaluate_hunt("", [("curl.yml", medium_curl)]).verdict == "pass"

    broad_worker = """
title: Outbound Connection From Web Server Worker
description: Detects outbound traffic from web workers.
logsource:
  category: network_connection
  product: linux
detection:
  selection_proc:
    Image|contains:
      - /php-fpm
      - /wp-content/upgrade/
    Initiated: true
  filter_internal:
    DestinationIp|cidr:
      - 10.0.0.0/8
      - 192.168.0.0/16
  condition: selection_proc and not filter_internal
level: high
"""
    report_w = evaluate_hunt("", [("worker.yml", broad_worker)])
    assert report_w.verdict == "block"
    assert any("DestinationIp" in item.message for item in report_w.blocking())
    assert any(item.check == "breadth" and "web worker" in item.message for item in report_w.findings)

    medium_worker = broad_worker.replace("level: high", "level: medium")
    assert evaluate_hunt("", [("worker.yml", medium_worker)]).verdict == "block"
    guarded = medium_worker.replace("condition: selection_proc and not filter_internal",
                                     "address:\n    DestinationIp|cidr: ['0.0.0.0/0', '::/0']\n"
                                     "  condition: selection_proc and address and not filter_internal")
    assert evaluate_hunt("", [("worker.yml", guarded)]).verdict == "pass"


def test_a_rule_with_no_query_for_a_required_target_blocks() -> None:
    rule = """
title: Shell with an odd logon
logsource: {category: process_creation, product: linux}
detection:
  selection: {Image|endswith: /sh, LogonId: '0x3e7'}
  condition: selection
"""
    report = evaluate_hunt("Some text", [("rule.yml", rule)])
    (finding,) = [item for item in report.blocking() if item.check == "conversion"]
    assert "elastic_eql (unmapped_fields)" in finding.message


def test_an_unchecked_conversion_is_not_a_pass(monkeypatch) -> None:
    monkeypatch.setattr("hecate_agent.core.sigma_transpiler.PYSIGMA_AVAILABLE", False)
    report = evaluate_hunt("Some text", [("powershell", _CLEAN)])
    assert report.verdict != "pass"
    assert any("no query was checked" in item.message for item in report.findings)
