"""Verify branch and type fidelity through the public converter on synthetic fixtures."""

import json
import re

import pytest
import yaml

from hecate_agent.core.sigma_transpiler import PYSIGMA_AVAILABLE, SigmaTranspiler

pytestmark = pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")


def convert(category, detection, targets, product=None, **extra):
    source = {"category": category}
    if product:
        source["product"] = product
    raw = yaml.safe_dump(dict(title="Fixture", logsource=source, detection=detection, **extra))
    return SigmaTranspiler().transpile(raw, targets)


def query(result):
    assert result.success, result.error_message
    return result.query


def single(**fields):
    return {"selection": fields, "condition": "selection"}


def test_windows_typed_ecs_regex_ports_and_cidrs():
    result = convert(
        "network_connection",
        single(
            **{
                "Image|re|i": r"^.*\\Service[0-9]+\.exe$",
                "DestinationPort": 8443,
                "DestinationIp|cidr": ["10.12.0.0/16", "192.168.0.0/16"],
            }
        ),
        ["elastic_eql"],
        "windows",
    )
    eql = query(result["elastic_eql"])
    assert "SigmaRegularExpression" not in eql
    assert "destination.port==8443" in eql
    assert 'cidrMatch(destination.ip, "10.12.0.0/16")' in eql
    assert 'cidrMatch(destination.ip, "192.168.0.0/16")' in eql
    literal, _ = json.JSONDecoder().raw_decode(eql.split(" regex~ ")[1])
    assert re.fullmatch(literal, r"C:\Tools\Service2.exe", re.I)
    assert not re.fullmatch(literal, r"C:\Tools\Service2.exe.old", re.I)


@pytest.mark.parametrize("product", ["windows", "linux"])
@pytest.mark.parametrize("scope", [None, "write"])
def test_file_activity_is_opt_in_only_for_sentinel(product, scope):
    extra = {"x_hecate_file_activity": scope} if scope else {}
    out = convert(
        "file_event",
        single(**{"TargetFilename|endswith": [r"\client.exe", "/client"]}),
        ["elastic_eql", "sentinel_kql"],
        product,
        **extra,
    )
    eql, kql = query(out["elastic_eql"]), query(out["sentinel_kql"])
    assert eql.count('event.type in ("creation", "change")') == 1
    assert ('ActionType in~ ("FileCreated", "FileModified")' in kql) == bool(scope)
    if product == "windows":
        # Mixed list includes forward-slash "/client", which T23 intentionally
        # keeps as FolderPath rather than collapsing to a Windows FileName.
        assert 'FolderPath endswith "\\\\client.exe" or FolderPath endswith "/client"' in kql


def test_invalid_file_scope_rejected():
    out = convert("process_creation", single(Image="a"), ["elastic_eql"], x_hecate_file_activity="write")
    assert not out["elastic_eql"].success


def test_branch_local_regexes_do_not_filter_other_spl_branches():
    detection = {
        "image": {"Image|endswith": r"\worker.exe"},
        "start": {"Image|endswith": r"\shell.exe", "CommandLine|re|i": r'^open ".*\\worker\.exe"$'},
        "update": {"Image|endswith": r"\manager.exe", "CommandLine|re": "^update$"},
        "condition": "image or start or update",
    }
    out = convert("process_creation", detection, ["splunk_spl", "sentinelone_s1ql", "elastic_eql", "sentinel_kql"], "windows")
    spl = query(out["splunk_spl"])
    base, where = spl.split("\n| where ")
    assert "(EventCode=1 OR EventID=1)" in base and "| search " not in spl
    assert where.count(" OR ") == 2
    assert spl.count("match('CommandLine', ") == 2
    assert spl.count("match('Image', ") == 3
    s1 = query(out["sentinelone_s1ql"])
    assert s1.count("TgtProcCmdLine RegExp") == 2
    eql = query(out["elastic_eql"])
    assert 'host.os.type:"windows" and (' in eql
    assert " regex~ " in eql and " regex " in eql
    assert 'FileName =~ "worker.exe"' in query(out["sentinel_kql"])
    for text, marker in [(s1, "TgtProcCmdLine RegExp "), (spl, "match('CommandLine', ")]:
        regex, _ = json.JSONDecoder().raw_decode(text.split(marker)[1])
        assert re.search(regex, r'OPEN "C:\app\worker.exe"')
        assert not re.search(regex, r'OPEN "C:\app\worker.exe.bak"')


def test_spl_regex_negation_stays_inside_boolean_tree():
    out = convert(
        "process_creation",
        {
            "one": {"Image|endswith": r"\service.exe"},
            "two": {"CommandLine|re": "^inventory$"},
            "condition": "one and not two",
        },
        ["splunk_spl"],
    )
    spl = query(out["splunk_spl"])
    assert " AND NOT " in spl and "isnotnull('CommandLine')" in spl


def test_cross_platform_dns_preserves_basename_and_source():
    detection = {
        "version": {"Image|re|i": r"^(.*[\\/])?client-v[0-9]+(\.exe)?$"},
        "plain": {"Image": ["client.exe", "client"]},
        "paths": {"Image|endswith": [r"\client.exe", "/client"]},
        "condition": "version or plain or paths",
    }
    out = convert("dns_query", detection, None)
    eql = query(out["elastic_eql"])
    assert eql.startswith("network where dns.question.name != null and (")
    assert "host.os.type" not in eql
    s1 = query(out["sentinelone_s1ql"])
    assert "EndpointOS" not in s1 and "In Contains" not in s1
    assert 'RegExp "(?i)^client$"' in s1
    spl = query(out["splunk_spl"])
    assert spl.startswith("QueryName=*\n| where ")
    cql = query(out["crowdstrike_cql"])
    assert "DnsRequest" in cql and "ContextBaseFileName=/^client-v" in cql
    assert "event_platform" not in cql
    assert not out["sentinel_kql"].success


def test_dns_does_not_discard_directories_on_basename_only_backend():
    out = convert("dns_query", single(**{"Image|endswith": [r"\tools\client.exe", "/bin/client"]}), ["crowdstrike_cql"])
    assert not out["crowdstrike_cql"].success


def test_leql_keeps_backslash_and_escapes_delimiter_once():
    out = convert("process_creation", single(**{"CommandLine|re|i": r'^"([a-z]:\\|/)[a-z]+\.log"$'}), ["rapid7_leql"])
    q = query(out["rapid7_leql"])
    regex = q.split("=/")[1].rsplit("/i", 1)[0]
    assert re.search(regex, r'"C:\job.log"', re.I)
    assert re.search(regex, '"/job.log"', re.I)
    assert not re.search(regex, '"/jobxlog"', re.I)


@pytest.mark.parametrize(
    ("target", "raw"),
    [
        ("elastic_eql", 'process where field:"SigmaRegularExpression(regexp=SigmaString([]))"'),
        ("splunk_spl", '* | search OR other="match"'),
    ],
)
def test_rejects_previously_malformed_renderings(target, raw):
    assert not SigmaTranspiler().validate_query(target, raw).is_valid


def test_mixed_platform_process_does_not_assume_windows():
    out = convert(
        "process_creation", single(**{"Image|endswith": [r"\sample.exe", "/sample"]}), ["elastic_eql", "sentinelone_s1ql"]
    )
    assert "host.os.type" not in query(out["elastic_eql"])
    assert "EndpointOS" not in query(out["sentinelone_s1ql"])


def test_file_write_scope_warning_survives_conversion_cache():
    for _ in range(2):
        out = convert("file_event", single(TargetFilename="/opt/sample"), ["splunk_spl"], x_hecate_file_activity="write")
        query(out["splunk_spl"])
        assert "WRITE_SOURCE_REQUIRED" in [issue.code for issue in out["splunk_spl"].validation.issues]


@pytest.mark.parametrize(
    ("condition", "guard"),
    [
        ("exact or suffix", False),
        ("exact and image", False),
        ("exact or image", True),
        ("image and not suffix", True),
    ],
)
def test_dns_guard_only_when_a_match_can_lack_the_name(condition, guard):
    selectors = {
        "exact": {"QueryName": "sample.test"},
        "suffix": {"QueryName|endswith": ".sample.test"},
        "image": {"Image|endswith": "/client"},
    }
    detection = {name: item for name, item in selectors.items() if name in condition}
    detection["condition"] = condition
    eql = query(convert("dns_query", detection, ["elastic_eql"], "macos")["elastic_eql"])
    assert ("dns.question.name != null" in eql) == guard
    if condition == "exact or suffix":
        assert eql == 'network where host.os.type:"macos" and (dns.question.name like~ ("sample.test", "*.sample.test"))'


@pytest.mark.parametrize("product", [None, "windows", "linux", "macos"])
def test_elastic_file_event_scopes_both_alternatives_to_writes(product):
    detection = {
        "one": {"TargetFilename|endswith": ".txt"},
        "two": {"TargetFilename|endswith": ".log"},
        "condition": "one or two",
    }
    eql = query(convert("file_event", detection, ["elastic_eql"], product)["elastic_eql"])
    assert eql.startswith("file where ")
    assert 'event.type in ("creation", "change") and ' in eql
    assert ".txt" in eql and ".log" in eql


@pytest.mark.parametrize(
    ("category", "fields", "code"),
    [
        ("process_creation", {"Image": "worker.exe"}, 1),
        ("file_event", {"TargetFilename|endswith": ".log"}, 11),
        ("network_connection", {"DestinationPort": 8443}, 3),
    ],
)
@pytest.mark.parametrize("service", ["sysmon", None])
def test_splunk_limits_sysmon_records_to_the_requested_activity(category, fields, code, service):
    source = {"category": category, "product": "windows"}
    if service:
        source["service"] = service
    raw = yaml.safe_dump({"title": "Synthetic activity", "logsource": source, "detection": single(**fields)})
    for _ in range(2):  # Check validation warnings on a cache hit too.
        result = SigmaTranspiler().transpile(raw, ["splunk_spl"])["splunk_spl"]
        spl = query(result)
        assert f"(EventCode={code} OR EventID={code})" in spl
        warnings = [issue.code for issue in result.validation.issues]
        if service:
            assert 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational"' in spl
            assert "NOT " not in spl and "SPLUNK_EVENT_SCOPE" not in warnings
        else:
            assert spl.startswith("(NOT (source=")
            assert 'sourcetype="*Microsoft-Windows-Sysmon/Operational"' in spl
            assert f") OR (EventCode={code} OR EventID={code})) AND (" in spl
            assert warnings.count("SPLUNK_EVENT_SCOPE") == 1


def test_splunk_scope_wraps_the_entire_base_search_before_regex_stages():
    detection = {"one": {"Image": "worker"}, "two": {"ParentImage": "daemon"}, "condition": "one or two"}
    grouped = query(convert("process_creation", detection, ["splunk_spl"], "linux")["splunk_spl"])
    assert grouped.endswith(' AND (Image="worker" OR ParentImage="daemon")')
    regex = query(convert("process_creation", single(**{"Image|re": "^worker$"}), ["splunk_spl"])["splunk_spl"])
    assert regex.endswith('(EventCode=1 OR EventID=1))\n| regex Image="^worker$"')


def test_splunk_other_provider_keeps_its_filter_and_an_unrelated_category_is_unchanged():
    raw = yaml.safe_dump(
        {
            "title": "Synthetic activity",
            "logsource": {"category": "process_creation", "product": "windows", "service": "security"},
            "detection": single(Image="worker.exe"),
        }
    )
    result = SigmaTranspiler().transpile(raw, ["splunk_spl"])["splunk_spl"]
    assert 'source="WinEventLog:Security"' in query(result)
    assert "SPLUNK_EVENT_SCOPE" in [issue.code for issue in result.validation.issues]
    dns = convert("dns_query", single(QueryName="example.invalid"), ["splunk_spl"])["splunk_spl"]
    assert "EventCode" not in query(dns)
    assert "SPLUNK_EVENT_SCOPE" not in [issue.code for issue in dns.validation.issues]


def test_explicit_sysmon_without_product_cannot_match_a_different_providers_event_id():
    raw = yaml.safe_dump(
        {
            "title": "Process start",
            "logsource": {"category": "process_creation", "service": "sysmon"},
            "detection": single(Image="worker"),
        }
    )
    spl = query(SigmaTranspiler().transpile(raw, ["splunk_spl"])["splunk_spl"])
    assert 'source="Sysmon"' in spl and 'sourcetype="Sysmon"' in spl
    assert "NOT " not in spl and "AND (EventCode=1 OR EventID=1)" in spl
