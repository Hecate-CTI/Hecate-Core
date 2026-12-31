"""Unit tests for multi-target Sigma transpiler (MDE KQL, CrowdStrike CQL, Rapid7 LEQL)."""

import pytest

from hecate_agent.core.sigma_transpiler import (
    PYSIGMA_AVAILABLE,
    SigmaTranspiler,
)


@pytest.fixture
def sample_process_creation_rule() -> str:
    return """
title: Detection of Daemon Tools Lite Service Execution via DTHelper.exe
id: 1ad689ca-013c-4b3b-98ee-1a8f34a7e809
status: experimental
description: Detects DTHelper.exe service execution
references:
  - https://vulncheck.com/cve/CVE-2026-8398
author: hecate
date: '2026-10-26'
tags:
  - attack.t1190
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\DTHelper.exe'
    CommandLine|contains: '--service'
  condition: selection
falsepositives:
  - Legitimate administrative maintenance
level: high
"""


@pytest.fixture
def sample_network_rule() -> str:
    return """
title: Outbound Connection to Malicious IP
id: 2bd689ca-013c-4b3b-98ee-1a8f34a7e810
status: experimental
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationIp: '168.138.40.244'
    DestinationPort: 443
  condition: selection
level: high
"""


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed in environment")
class TestSigmaTranspiler:
    @pytest.mark.parametrize("initiated", [True, False])
    def test_mde_rejects_silently_dropped_network_direction(self, initiated):
        import yaml

        rule = yaml.safe_dump(
            {
                "title": "Directional network test",
                "logsource": {"category": "network_connection", "product": "windows"},
                "detection": {
                    "selection": {"Image|endswith": r"\wscript.exe", "Initiated": initiated},
                    "condition": "selection",
                },
            }
        )
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert not result.success and result.query is None
        assert "Initiated direction predicate" in result.error_message

    @pytest.mark.parametrize("cidr", ["::/0", "fc00::/7"])
    def test_mde_rejects_ipv6_in_cidr_filters(self, cidr):
        import yaml

        rule = yaml.safe_dump(
            {
                "title": "Mixed address family test",
                "logsource": {"category": "network_connection", "product": "windows"},
                "detection": {
                    "selection": {"Image|endswith": r"\wscript.exe"},
                    "private": {"DestinationIp|cidr": ["10.0.0.0/8", cidr]},
                    "condition": "selection and not private",
                },
            }
        )
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert not result.success and result.query is None
        assert "cannot preserve IPv6" in result.error_message

    def test_mde_still_converts_ipv4_only_cidr(self):
        rule = """title: IPv4 network
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationIp|cidr: 10.0.0.0/8
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert result.success, result.error_message
        assert 'ipv4_is_in_range(RemoteIP, "10.0.0.0/8")' in result.query

    def test_proxy_eql_maps_user_agent_and_rejects_unknown_fields(self):
        rule = """title: WebDAV redirector
logsource:
  category: proxy
detection:
  selection:
    c-useragent|startswith: Microsoft-WebDAV-MiniRedir/
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
        assert result.success, result.error_message
        assert "user_agent.original" in result.query and "c-useragent" not in result.query
        assert "Microsoft-WebDAV-MiniRedir/*" in result.query
        unmapped = rule.replace("c-useragent|startswith", "UnmappedProxyField|startswith")
        result = SigmaTranspiler().transpile(unmapped, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
        assert not result.success and result.query is None
        assert "Proxy ECS mapping does not support field" in result.error_message

    def test_linux_eql_maps_file_paths_to_ecs(self):
        rule = """title: Preload file
id: c5da0b47-4dbb-4d3e-a23d-f59701709122
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename: /etc/ld.so.preload
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
        assert result.success
        assert "file.path" in result.query and "TargetFilename" not in result.query
        unmapped = rule.replace("TargetFilename: /etc/ld.so.preload", "Hashes: SHA256=abc")
        result = SigmaTranspiler().transpile(unmapped, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
        assert not result.success
        assert "Linux ECS mapping does not support field" in result.error_message

    def test_http_kql_requires_real_column_mappings(self):
        rule = """title: Metrics endpoint
id: c5da0b47-4dbb-4d3e-a23d-f59701709123
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem: /api/v1/metrics
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert not result.success
        assert "explicit deployed table and field mapping" in result.error_message

    def test_leql_preserves_path_and_wildcard_matching(self):
        import re
        from sigma.conversion.state import ConversionState
        from sigma.types import SigmaString
        from hecate_agent.core.sigma_transpiler import InsightIDRBackend

        backend = InsightIDRBackend()
        for value, positive, negative in [
            (r"*\\Temp\\*", r"C:\Users\Alice\Temp\sample.js", r"C:\Users\Alice\Templates\sample.js"),
            ("*scheduled task*", "Create scheduled task", "Create scheduled job"),
            ("example.com", "EXAMPLE.COM", "exampleXcom"),
            ("/api/v1/*", "/api/v1/repos", "/api/v2/repos"),
        ]:
            encoded = backend.convert_value_str(SigmaString(value), ConversionState())
            assert encoded.startswith("/^") and encoded.endswith("$/i")
            pattern = encoded[1:-2]
            assert re.search(pattern, positive, re.I)
            assert not re.search(pattern, negative, re.I)

    def test_dns_kql_uses_sentinel_asim_and_preserves_boolean_condition(self):
        rule = """
title: DNS domain and subdomain lookup
id: c5da0b47-4dbb-4d3e-a23d-f59701709124
logsource:
  category: dns_query
  product: windows
detection:
  exact:
    QueryName: example.com
  subdomain:
    QueryName|endswith: .example.com
  exclusion:
    QueryName: approved.example.com
  condition: (exact or subdomain) and not exclusion
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert result.success, result.error_message
        assert result.query.startswith("_Im_Dns | where ")
        assert 'DnsQuery in~ ("example.com")' in result.query
        assert 'DnsQuery endswith ".example.com"' in result.query
        assert 'not(DnsQuery =~ "approved.example.com")' in result.query
        assert "DeviceEvents" not in result.query

    def test_dns_kql_rejects_fields_without_an_asim_mapping(self):
        rule = """
title: DNS with an unsupported field
id: c5da0b47-4dbb-4d3e-a23d-f59701709125
logsource:
  category: dns_query
detection:
  selection:
    QueryName: example.com
    UnknownDnsField: value
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert not result.success
        assert "UnknownDnsField" in result.error_message

    def test_transpile_process_creation_all_targets(self, sample_process_creation_rule):
        transpiler = SigmaTranspiler()
        results = transpiler.transpile(sample_process_creation_rule)

        assert SigmaTranspiler.TARGET_MDE in results
        assert SigmaTranspiler.TARGET_CROWDSTRIKE in results
        assert SigmaTranspiler.TARGET_RAPID7 in results
        assert SigmaTranspiler.TARGET_SENTINELONE in results
        assert SigmaTranspiler.TARGET_SPLUNK in results
        assert SigmaTranspiler.TARGET_ELASTIC in results

        # 1. Microsoft Defender / Sentinel KQL
        mde = results[SigmaTranspiler.TARGET_MDE]
        assert mde.success is True
        assert mde.dialect == "kql"
        assert mde.file_extension == ".kql"
        assert "DeviceProcessEvents" in mde.query
        assert "DTHelper.exe" in mde.query

        # 2. CrowdStrike Falcon CQL
        cs = results[SigmaTranspiler.TARGET_CROWDSTRIKE]
        assert cs.success is True
        assert cs.dialect == "cql"
        assert cs.file_extension == ".cql"
        assert "ProcessRollup2" in cs.query or "DTHelper" in cs.query

        # 3. Rapid7 InsightIDR LEQL
        r7 = results[SigmaTranspiler.TARGET_RAPID7]
        assert r7.success is True
        assert r7.dialect == "leql"
        assert r7.file_extension == ".leql"
        assert r7.query.startswith("where(")
        assert r"DTHelper\.exe" in r7.query

        # 4. SentinelOne S1QL
        s1 = results[SigmaTranspiler.TARGET_SENTINELONE]
        assert s1.success is True
        assert s1.dialect == "s1ql"
        assert s1.file_extension == ".s1ql"
        assert "Process Creation" in s1.query
        assert "DTHelper.exe" in s1.query

        # 5. Splunk SPL
        sp = results[SigmaTranspiler.TARGET_SPLUNK]
        assert sp.success is True
        assert sp.dialect == "spl"
        assert sp.file_extension == ".spl"
        assert "DTHelper.exe" in sp.query

        # 6. Elastic EQL
        eq = results[SigmaTranspiler.TARGET_ELASTIC]
        assert eq.success is True
        assert eq.dialect == "eql"
        assert eq.file_extension == ".eql"
        assert "process.executable" in eq.query
        assert ".caseless" not in eq.query
        assert "DTHelper.exe" in eq.query

    def test_transpile_network_connection(self, sample_network_rule):
        transpiler = SigmaTranspiler()
        results = transpiler.transpile(sample_network_rule)

        # MDE KQL should target DeviceNetworkEvents
        mde = results[SigmaTranspiler.TARGET_MDE]
        assert mde.success is True
        assert "DeviceNetworkEvents" in mde.query
        assert "168.138.40.244" in mde.query

        # Rapid7 should query destination_ip / port
        r7 = results[SigmaTranspiler.TARGET_RAPID7]
        assert r7.success is True
        assert "where(" in r7.query
        assert r"168\.138\.40\.244" in r7.query

        # SentinelOne should query DstIP / DstPort
        s1 = results[SigmaTranspiler.TARGET_SENTINELONE]
        assert s1.success is True
        assert "168.138.40.244" in s1.query
        assert "443" in s1.query

        # Splunk should query DestinationIp / DestinationPort
        sp = results[SigmaTranspiler.TARGET_SPLUNK]
        assert sp.success is True
        assert "168.138.40.244" in sp.query

        # Elastic should query destination.ip / destination.port
        eq = results[SigmaTranspiler.TARGET_ELASTIC]
        assert eq.success is True
        assert "168.138.40.244" in eq.query

    def test_normalize_rule_adds_windows_product_if_missing(self):
        rule_without_product = """
title: Test Process Rule
id: 3ad689ca-013c-4b3b-98ee-1a8f34a7e811
status: experimental
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\malware.exe'
  condition: selection
"""
        normalized = SigmaTranspiler.normalize_rule_for_backends(rule_without_product)
        assert "product: windows" in normalized

        transpiler = SigmaTranspiler()
        results = transpiler.transpile(rule_without_product)
        # Should succeed for MDE, CrowdStrike, and Rapid7 despite original missing product: windows
        assert results[SigmaTranspiler.TARGET_MDE].success is True
        assert results[SigmaTranspiler.TARGET_CROWDSTRIKE].success is True
        assert results[SigmaTranspiler.TARGET_RAPID7].success is True

    def test_unix_paths_do_not_invent_linux(self):
        rule_without_product = """
title: Node launching sh
id: 287970fb-1f86-4536-b929-cde93d7ccdfb
status: experimental
logsource:
  category: process_creation
detection:
  selection:
    ParentImage|endswith: /node
    ParentCommandLine|contains: node-red
    Image|endswith: /sh
  condition: selection
"""
        normalized = SigmaTranspiler.normalize_rule_for_backends(rule_without_product)
        assert "product" not in normalized  # the same paths exist on macOS
        eql = SigmaTranspiler().transpile(rule_without_product, ["elastic_eql"])["elastic_eql"]
        assert eql.success and "process.parent.executable" in eql.query
        assert "host.os.type" not in eql.query
        file_rule = rule_without_product.replace("process_creation", "file_event").replace(
            "    Image|endswith: /sh", "    TargetFilename|endswith: /sample"
        )
        file_eql = SigmaTranspiler().transpile(file_rule, ["elastic_eql"])["elastic_eql"]
        assert file_eql.success and "file.path" in file_eql.query and "host.os.type" not in file_eql.query

        s1 = SigmaTranspiler().transpile(rule_without_product).get(SigmaTranspiler.TARGET_SENTINELONE)
        assert s1.success and "EndpointOS" not in s1.query

    def test_normalize_rule_leaves_web_paths_without_os(self):
        rule = """
title: POST flows
id: 0131dcf2-509b-4c42-bcad-e02ea5271995
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
    cs-uri-stem: /flows
  condition: selection
"""
        assert "product" not in SigmaTranspiler.normalize_rule_for_backends(rule)

    def test_splunk_expands_cidr_instead_of_literal_string(self):
        rule = """
title: Outbound non-RFC1918
id: 9b2f6c11-2a3d-4e5f-8b9c-0d1e2f3a4b5c
status: experimental
logsource:
  category: network_connection
  product: linux
detection:
  selection:
    Image|endswith: /salt-master
    Initiated: true
  filter:
    DestinationIp|cidr:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
      - 127.0.0.0/8
  condition: selection and not filter
"""
        res = SigmaTranspiler().transpile(rule, targets=[SigmaTranspiler.TARGET_SPLUNK])
        spl = res[SigmaTranspiler.TARGET_SPLUNK]
        assert spl.success is True
        assert spl.query is not None
        assert "10.0.0.0/8" not in spl.query
        assert "172.16.0.0/12" not in spl.query
        assert 'DestinationIp IN ("10.*")' in spl.query
        assert 'DestinationIp IN ("192.168.*")' in spl.query

    def test_sentinelone_omits_windows_os_for_generic_network_and_dns(self):
        for category, field, val in [
            ("network_connection", "DestinationIp", "217.28.130.150"),
            ("dns_query", "QueryName", "bad.invalid-test.tld"),
        ]:
            rule = f"""
title: Generic {category} IOC
id: 4a5b6c7d-8e9f-4a0b-8c1d-2e3f4a5b6c7d
status: experimental
logsource:
  category: {category}
detection:
  selection:
    {field}: {val}
  condition: selection
"""
            res = SigmaTranspiler().transpile(rule, targets=[SigmaTranspiler.TARGET_SENTINELONE])
            s1 = res[SigmaTranspiler.TARGET_SENTINELONE]
            assert s1.success is True
            assert s1.query is not None
            assert 'EndpointOS = "windows"' not in s1.query

    def test_sentinelone_escapes_trailing_windows_backslash(self):
        rule = """
title: File Named sys.exe Written Under User AppData Roaming Directory
id: 594b988e-fce3-47cc-a815-5789738cb2da
status: experimental
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|contains: \\AppData\\Roaming\\
    TargetFilename|endswith: \\sys.exe
  condition: selection
"""
        res = SigmaTranspiler().transpile(rule, targets=[SigmaTranspiler.TARGET_SENTINELONE])
        s1 = res[SigmaTranspiler.TARGET_SENTINELONE]
        assert s1.success is True, s1.error_message
        assert s1.query is not None
        assert r"\\AppData\\Roaming\\" in s1.query
        assert r"\\sys.exe" in s1.query

    def test_format_markdown_queries(self, sample_process_creation_rule):
        transpiler = SigmaTranspiler()
        results = transpiler.transpile(sample_process_creation_rule)
        markdown = transpiler.format_markdown_queries(results)

        assert "##### Native EDR & SIEM Queries" in markdown
        assert "Microsoft Defender / Microsoft Sentinel (KQL)" in markdown
        assert "CrowdStrike Falcon" in markdown
        assert "Rapid7 InsightIDR" in markdown
        assert "SentinelOne" in markdown
        assert "Splunk" in markdown
        assert "Elastic Security" in markdown
        assert "```kql" in markdown
        assert "```cql" in markdown
        assert "```spl" in markdown
        assert "```eql" in markdown
        assert "```text" in markdown
        assert "where(" in markdown

    def test_transpile_invalid_rule_graceful_error(self):
        transpiler = SigmaTranspiler()
        results = transpiler.transpile("this is not valid sigma yaml: [unclosed")
        for target, res in results.items():
            assert res.success is False
            assert res.query is None
            assert res.error_message is not None

    def test_webserver_fields_do_not_fall_back_to_unmapped_kql(self):
        web_rule = """
title: Webserver Access Rule
id: 4ad689ca-013c-4b3b-98ee-1a8f34a7e812
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|contains: '/api/v1/admin'
    sc-status: 200
  condition: selection
level: medium
"""
        transpiler = SigmaTranspiler()
        results = transpiler.transpile(web_rule)
        mde = results[SigmaTranspiler.TARGET_MDE]
        assert mde.success is False
        assert "explicit deployed table and field mapping" in mde.error_message
        assert mde.query is None
        # No mapping exists for these, and Sigma's own names would match nothing.
        for target in (SigmaTranspiler.TARGET_RAPID7, SigmaTranspiler.TARGET_CROWDSTRIKE, SigmaTranspiler.TARGET_SPLUNK):
            assert results[target].status == "unmapped_fields" and results[target].query is None
            assert "cs-uri-stem" in results[target].unmapped_fields
        eq = results[SigmaTranspiler.TARGET_ELASTIC]
        assert eq.success is True
        assert "/api/v1/admin" in eq.query
        # SentinelOne is endpoint-focused and gracefully reports conversion error for webserver
        s1 = results[SigmaTranspiler.TARGET_SENTINELONE]
        assert s1.success is False
        assert s1.query is None
        assert s1.error_message is not None

    def test_backend_caching_and_clear_cache(self, sample_process_creation_rule):
        SigmaTranspiler.clear_cache()
        from hecate_agent.core.sigma_transpiler import _BACKEND_CACHE

        assert len(_BACKEND_CACHE) == 0

        transpiler = SigmaTranspiler()
        res1 = transpiler.transpile(sample_process_creation_rule)
        cache_size_after_first = len(_BACKEND_CACHE)
        assert cache_size_after_first > 0

        # Second transpile reuses cached backends
        res2 = transpiler.transpile(sample_process_creation_rule)
        assert len(_BACKEND_CACHE) == cache_size_after_first

        for target in SigmaTranspiler.SUPPORTED_TARGETS:
            assert res1[target].query == res2[target].query
            assert res1[target].success == res2[target].success

        # clear_cache clears the dictionary
        SigmaTranspiler.clear_cache()
        assert len(_BACKEND_CACHE) == 0

    def test_dns_kql_supports_standard_asim_fields(self):
        rule = """
title: ASIM DNS multi-field query
id: 5ad689ca-013c-4b3b-98ee-1a8f34a7e813
status: experimental
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName: evil.example.com
    DestinationIp: 1.1.1.1
    QueryType: A
  condition: selection
"""
        result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_MDE])[SigmaTranspiler.TARGET_MDE]
        assert result.success, result.error_message
        assert result.query.startswith("_Im_Dns | where ")
        assert 'DnsQuery =~ "evil.example.com"' in result.query
        assert 'DstIpAddr =~ "1.1.1.1"' in result.query
        assert 'DnsQueryType =~ "A"' in result.query

    def test_linux_and_macos_network_connection_with_initiated(self):
        linux_rule = """
title: Linux Outbound Network Connection
id: 6ad689ca-013c-4b3b-98ee-1a8f34a7e814
status: experimental
logsource:
  category: network_connection
  product: linux
detection:
  selection:
    DestinationIp: 198.51.100.1
    DestinationPort: 443
    Initiated: true
  condition: selection
"""
        transpiler = SigmaTranspiler()
        res_linux = transpiler.transpile(linux_rule)
        # Elastic EQL maps Initiated to network.direction and uses typed category
        assert res_linux[SigmaTranspiler.TARGET_ELASTIC].success
        assert res_linux[SigmaTranspiler.TARGET_ELASTIC].query.startswith("network where ")
        assert 'network.direction=="egress"' in res_linux[SigmaTranspiler.TARGET_ELASTIC].query
        # Rapid7 LEQL encodes direction as OUTBOUND/INBOUND string, not boolean
        assert res_linux[SigmaTranspiler.TARGET_RAPID7].success
        assert "direction=/^OUTBOUND$/i" in res_linux[SigmaTranspiler.TARGET_RAPID7].query
        assert "direction=true" not in res_linux[SigmaTranspiler.TARGET_RAPID7].query
        # SentinelOne S1QL does not have an Initiated field and must fail closed
        assert not res_linux[SigmaTranspiler.TARGET_SENTINELONE].success
        # CrowdStrike non-Windows FDR cannot preserve Initiated and must fail closed
        assert not res_linux[SigmaTranspiler.TARGET_CROWDSTRIKE].success

        win_rule = linux_rule.replace("product: linux", "product: windows")
        res_win = transpiler.transpile(win_rule, [SigmaTranspiler.TARGET_CROWDSTRIKE])
        assert not res_win[SigmaTranspiler.TARGET_CROWDSTRIKE].success
        assert "Initiated predicate" in res_win[SigmaTranspiler.TARGET_CROWDSTRIKE].error_message

        macos_rule = """
title: macOS Outbound Network Connection
id: 7ad689ca-013c-4b3b-98ee-1a8f34a7e815
status: experimental
logsource:
  category: network_connection
  product: macos
detection:
  selection:
    DestinationIp: 203.0.113.50
    Initiated: true
  condition: selection
"""
        res_mac = transpiler.transpile(macos_rule)
        assert res_mac[SigmaTranspiler.TARGET_ELASTIC].success
        assert res_mac[SigmaTranspiler.TARGET_ELASTIC].query.startswith("network where ")
        assert "destination.ip" in res_mac[SigmaTranspiler.TARGET_ELASTIC].query
        assert not res_mac[SigmaTranspiler.TARGET_SENTINELONE].success
        # Splunk's field names come from Sysmon, which macOS does not have.
        assert res_mac[SigmaTranspiler.TARGET_SPLUNK].status == "unmapped_fields"

    def test_crowdstrike_parenthesizes_or_and_maps_non_windows_fields(self):
        proc_rule = """
title: macOS curl hidden staging
id: 8ad689ca-013c-4b3b-98ee-1a8f34a7e816
status: experimental
logsource:
  category: process_creation
  product: macos
detection:
  sel:
    Image|endswith: /curl
    CommandLine|contains:
      - /tmp/.
      - -o .
  flt:
    CommandLine|contains: -o ./
  condition: sel and not flt
"""
        res = SigmaTranspiler().transpile(proc_rule, [SigmaTranspiler.TARGET_CROWDSTRIKE])[SigmaTranspiler.TARGET_CROWDSTRIKE]
        assert res.success, res.error_message
        assert "#event_simpleName=/^ProcessRollup2$/i" in res.query
        assert "(CommandLine=/\\/tmp\\/\\./i or CommandLine=/-o \\./i)" in res.query

        file_rule = """
title: Linux cron write
id: 8ad689ca-013c-4b3b-98ee-1a8f34a7e817
status: experimental
logsource:
  category: file_event
  product: linux
detection:
  sel:
    TargetFilename|startswith: /etc/cron.d/
  condition: sel
"""
        fres = SigmaTranspiler().transpile(file_rule, [SigmaTranspiler.TARGET_CROWDSTRIKE])[SigmaTranspiler.TARGET_CROWDSTRIKE]
        assert fres.success, fres.error_message
        assert "TargetFileName=" in fres.query
        assert "TargetFilename=" not in fres.query

    def test_elastic_eql_uses_typed_event_categories(self):
        cases = [
            ("process_creation", "linux", "Image|endswith: /bin/sh", "process where "),
            ("file_event", "linux", "TargetFilename|startswith: /etc/cron.d/", "file where "),
            ("network_connection", "linux", "DestinationIp: 203.0.113.5", "network where "),
            ("dns_query", "macos", "QueryName: example.invalid", "network where "),
        ]
        t = SigmaTranspiler()
        for cat, prod, line, prefix in cases:
            rule = f"""title: cat test
logsource:
  category: {cat}
  product: {prod}
detection:
  sel:
    {line}
  condition: sel
"""
            res = t.transpile(rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
            assert res.success, res.error_message
            assert res.query.startswith(prefix + f'host.os.type:"{prod}" and '), (cat, res.query)

    def test_splunk_parenthesizes_or_inside_and(self):
        rule = """
title: NetScaler Exploit Precedence
id: 9b26f130-1c4f-46b9-b9b2-b2a1019b8c7d
status: experimental
logsource:
  category: webserver
detection:
  selection_vpn_stem:
    cs-uri-stem|contains:
      - /vpn/
      - /nf/auth/
  selection_traversal:
    cs-uri-stem|contains:
      - /../
      - /%2e%2e/
  selection_query:
    cs-uri-query|contains:
      - '../'
      - ';id'
  condition: selection_vpn_stem and (selection_traversal or selection_query)
"""
        res = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_SPLUNK], ["cs-uri-stem", "cs-uri-query"])[
            SigmaTranspiler.TARGET_SPLUNK
        ]
        assert res.success, res.error_message
        assert '("cs-uri-stem" IN ("*/../*", "*/%2e%2e/*") OR "cs-uri-query" IN ("*../*", "*;id*"))' in res.query

    def test_write_transpiled_queries_prune_stale(self, tmp_path):
        from hecate_agent.core.sigma_transpiler import write_transpiled_queries

        rule_path = tmp_path / "rule.yml"
        stale_cql = tmp_path / "rule.cql"
        stale_cql.write_text("old stale query\n", encoding="utf-8")
        rule = """
title: CORS Rule
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
  condition: selection
"""
        results = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_SPLUNK], ["cs-method"])
        written = list(write_transpiled_queries(rule_path, results, prune_stale=True))
        assert (tmp_path / "rule.spl") in written
        assert not stale_cql.exists()


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
@pytest.mark.parametrize(
    ("initiated", "direction"), [(True, "egress"), (False, "ingress"), ("true", "egress"), ("False", "ingress")]
)
def test_elastic_network_fields_preserve_ecs_types(initiated, direction):
    import yaml

    rule = yaml.safe_dump(
        {
            "title": "Typed Elastic network fields",
            "id": "0ed8a31d-175d-4801-a8ac-63faee020ab1",
            "logsource": {"product": "linux", "category": "network_connection"},
            "detection": {
                "selection": {"DestinationIp": ["192.0.2.1", "2001:db8::1"], "DestinationPort": 443, "Initiated": initiated},
                "condition": "selection",
            },
        }
    )
    result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
    assert result.success, result.error_message
    assert f'network.direction=="{direction}"' in result.query
    assert "destination.port==443" in result.query
    assert 'cidrMatch(destination.ip, "192.0.2.1/32")' in result.query
    assert 'cidrMatch(destination.ip, "2001:db8::1/128")' in result.query


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_os_neutral_and_linux_hashes_map_to_ecs_and_fail_closed_on_cql():
    sha256 = "a" * 64
    md5 = "b" * 32
    sha1 = "c" * 40
    neutral_rule = f"""
title: Hash sweep
logsource:
  category: process_creation
detection:
  selection:
    Hashes|contains:
      - SHA256={sha256}
      - MD5={md5}
      - SHA1={sha1}
  condition: selection
"""
    transpiler = SigmaTranspiler()
    res = transpiler.transpile(
        neutral_rule,
        [SigmaTranspiler.TARGET_ELASTIC, SigmaTranspiler.TARGET_CROWDSTRIKE, SigmaTranspiler.TARGET_MDE],
    )
    eql = res[SigmaTranspiler.TARGET_ELASTIC]
    assert eql.success, eql.error_message
    assert eql.query.startswith("process where ")
    assert "host.os.type" not in eql.query
    assert "winlog.event_data.Hashes" not in eql.query
    assert f'process.hash.sha256=="{sha256}"' in eql.query or f'process.hash.sha256:"{sha256}"' in eql.query
    assert f'process.hash.md5=="{md5}"' in eql.query or f'process.hash.md5:"{md5}"' in eql.query
    assert f'process.hash.sha1=="{sha1}"' in eql.query or f'process.hash.sha1:"{sha1}"' in eql.query

    cql = res[SigmaTranspiler.TARGET_CROWDSTRIKE]
    assert not cql.success and cql.query is None
    assert "combined Hashes field" in cql.error_message

    kql = res[SigmaTranspiler.TARGET_MDE]
    assert kql.success, kql.error_message
    assert f'SHA256 startswith "{sha256}"' in kql.query

    linux_rule = neutral_rule.replace(
        "category: process_creation",
        "category: process_creation\n  product: linux",
    )
    linux_eql = transpiler.transpile(linux_rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
    assert linux_eql.success, linux_eql.error_message
    assert f'process.hash.sha256=="{sha256}"' in linux_eql.query or f'process.hash.sha256:"{sha256}"' in linux_eql.query

    lib_rule = neutral_rule.replace("category: process_creation", "category: image_load")
    lib_eql = transpiler.transpile(lib_rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
    assert lib_eql.success, lib_eql.error_message
    assert f'file.hash.sha256=="{sha256}"' in lib_eql.query or f'file.hash.sha256:"{sha256}"' in lib_eql.query

    non_hash_linux = """
title: Non-hash Linux process rule
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: '/usr/bin/curl'
  condition: selection
"""
    non_hash_eql = transpiler.transpile(non_hash_linux, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
    assert non_hash_eql.success, non_hash_eql.error_message
    assert "process.executable" in non_hash_eql.query


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_windows_complete_hashes_and_dns_answer_use_ecs_with_source_scope():
    import yaml

    def query(category, selection):
        rule = {
            "title": "Windows fixture",
            "logsource": {"category": category, "product": "windows"},
            "detection": {"s": selection, "condition": "s"},
        }
        result = SigmaTranspiler().transpile(yaml.safe_dump(rule), ["elastic_eql"])["elastic_eql"]
        return result.query or result.error_message

    sha = "a" * 64
    for category, prefix in [("process_creation", "process"), ("image_load", "file")]:
        eql = query(category, {"Hashes|contains": [f"SHA256={sha}", f"MD5={'b' * 32}"]})
        assert f'{prefix}.hash.sha256:"{sha}"' in eql and f"{prefix}.hash.md5" in eql
        assert 'host.os.type:"windows"' in eql and " or " in eql
        assert "no field mapping for Hashes" in query(category, {"Hashes|contains": [f"SHA256={sha}", "IMPHASH=partial"]})
    dns = query("dns_query", {"QueryName": "example.test", "QueryResults|contains": "192.0.2.5"})
    assert 'dns.answers.data=="192.0.2.5"' in dns and "dns.question.name" in dns
    assert "no field mapping for QueryResults" in query("dns_query", {"QueryResults|contains": "type:  5 example.test;"})


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_elastic_audit_fields_keep_dataset_scope_and_conjunctions():
    import yaml

    def convert(source, selection, declared=()):
        rule = {"title": "Audit fixture", "logsource": source, "detection": {"s": selection, "condition": "s"}}
        return SigmaTranspiler().transpile(yaml.safe_dump(rule), ["elastic_eql"], declared)["elastic_eql"]

    cloud = convert(
        {"category": "cloud_audit", "product": "aws"},
        {"eventName": "AssumeRole", "eventSource": "sts.amazonaws.com", "userAgent|contains": "client"},
    )
    assert cloud.success and 'event.dataset:"aws.cloudtrail"' in cloud.query
    assert 'event.action:"AssumeRole"' in cloud.query and 'event.provider:"sts.amazonaws.com"' in cloud.query
    assert 'user_agent.original:"*client*"' in cloud.query and " or " not in cloud.query
    identity = convert({"category": "identity_audit"}, {"eventName": "Consent to application"})
    assert identity.success and "azure.auditlogs" in identity.query and "aws.cloudtrail" not in identity.query
    assert 'event.action:"Consent to application"' in identity.query
    custom = ({"category": "cloud_audit", "product": "custom"}, {"custom.operation": "Find"})
    assert convert(*custom).unmapped_fields == ["custom.operation"]
    native = convert(*custom, ["custom.operation"])
    assert native.success and 'custom.operation:"Find"' in native.query and "event.dataset" not in native.query


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("^(.*; *)?SESSID=[^;]*%60.*$", "(.*; *)?SESSID=[^;]*%60.*"),
        ("^[^;]*[$]$", "[^;]*[$]"),
        (r"cost\$", r".*cost\\$.*"),
    ],
)
def test_elastic_full_field_regex_anchors(pattern: str, expected: str) -> None:
    rule = f"""title: Cookie test
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|re: '{pattern}'
  condition: selection
"""
    out = SigmaTranspiler().transpile(rule, ["elastic_eql", "splunk_spl"], ["cs-user-agent"])
    assert out["elastic_eql"].success
    assert out["elastic_eql"].query == f'web where user_agent.original regex "{expected}"'
    if pattern.startswith("^"):
        assert pattern in (out["splunk_spl"].query or "")


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_regex_delimiters_follow_target_literal_syntax() -> None:
    rule = """title: Cookie path
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|re: '^SESSID=[^;]*[.][.][/].*$'
  condition: selection
"""
    out = SigmaTranspiler().transpile(rule, ["elastic_eql", "crowdstrike_cql"], ["cs-user-agent"])
    assert out["crowdstrike_cql"].success
    assert r"[\/]" in (out["crowdstrike_cql"].query or "")
    assert 'regex "SESSID=[^;]*[.][.][/].*"' in (out["elastic_eql"].query or "")


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_splunk_grouped_conjunction_inside_disjunction() -> None:
    rule = """title: Grouping
logsource:
  category: process_creation
  product: linux
detection:
  service:
    Image: worker
    ParentImage: daemon
  other:
    Image: helper
  condition: service or other
"""
    result = SigmaTranspiler().transpile(rule, ["splunk_spl"])["splunk_spl"]
    assert '(Image="worker" ParentImage="daemon") OR Image="helper"' in (result.query or "")


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_cql_preserves_already_escaped_regex_slash() -> None:
    rule = r"""title: Cookie path
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|re: '^a\/b$'
  condition: selection
"""
    out = SigmaTranspiler().transpile(rule, ["crowdstrike_cql"], ["cs-user-agent"])
    assert r"/^a\/b$/" in (out["crowdstrike_cql"].query or "")


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
@pytest.mark.parametrize("cidrs", [["0.0.0.0/0"], ["::/0"], ["0.0.0.0/0", "::/0"]])
def test_zero_prefix_means_an_address_not_a_wildcard(cidrs: list[str]) -> None:
    import ipaddress
    import re

    import yaml

    raw = yaml.safe_dump(
        {
            "title": "Egress to an address",
            "logsource": {"category": "network_connection", "product": "linux"},
            "detection": {
                "proc": {"Initiated": True},
                "valid": {"DestinationIp|cidr": cidrs},
                "internal": {"DestinationIp|cidr": "10.0.0.0/8"},
                "condition": "proc and valid and not internal",
            },
        }
    )
    rendered = SigmaTranspiler().transpile(raw, ["elastic_eql", "rapid7_leql", "splunk_spl"])
    assert all(result.success for result in rendered.values())
    eql = rendered["elastic_eql"].query or ""
    for cidr in cidrs:
        assert f'cidrMatch(destination.ip, "{cidr}")' in eql
    spl = rendered["splunk_spl"].query or ""
    leql = rendered["rapid7_leql"].query or ""
    assert 'NOT (DestinationIp IN ("10.*"))' in spl or 'NOT DestinationIp IN ("10.*")' in spl
    for query, extractor in [(spl, r'\| regex DestinationIp="([^"]+)"'), (leql, r"destination_address=/([^/]+)/")]:
        pattern = re.search(extractor, query)
        assert pattern and pattern[1].startswith("^") and pattern[1].endswith("$")
        for address in (
            "198.51.100.13",
            "0.0.0.0",
            "255.255.255.255",
            "2001:db8::2",
            "::",
            "1::",
            "::1",
            "::ffff:192.0.2.2",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:192.0.2.2",
            "1::5:6:192.0.2.2",
            "1:2:3:4:5:6:7::",
            "",
            "300.1.1.1",
            "010.2.3.4",
            "192.0.2",
            "not-an-ip",
            "2001:::2",
            "2001:db8::1::",
            "1:2:3:4:5:6:7:8::",
            "1:2:3:4:5:6:7",
            ":::",
            "1.2.3.4:80",
            "2001:db8::/32",
            "::ffff:300.1.1.1",
            "1:2:3:4:5:6::1.2.3.4",
        ):
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                expected = False
            else:
                expected = any(ip in ipaddress.ip_network(cidr) for cidr in cidrs)
            assert bool(re.search(pattern[1], address)) == expected, address


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_linux_file_query_preserves_target_and_writer_basenames() -> None:
    raw = """
title: Written script
logsource:
  category: file_event
  product: linux
detection:
  write:
    TargetFilename|endswith: .sh
    Image|endswith: /bash
  condition: write
"""
    result = SigmaTranspiler().transpile(raw, ["sentinel_kql"])["sentinel_kql"]
    assert result.success and result.query
    assert result.query.startswith("DeviceFileEvents\n")
    for prefix, alias in [("", "HecateTargetPath"), ("InitiatingProcess", "HecateWriterPath")]:
        assert f'{prefix}FolderPath endswith_cs strcat("/", {prefix}FileName)' in result.query
        assert f'strcat(trim_end("/+", {prefix}FolderPath), "/", {prefix}FileName)' in result.query
        assert f"{alias} endswith " in result.query


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
@pytest.mark.parametrize("product", ["linux", "macos", "osx"])
def test_unix_process_paths_and_platform_scope(product: str) -> None:
    raw = f"""title: Service alternatives
logsource: {{category: process_creation, product: {product}}}
detection:
  direct:
    ParentImage|endswith: /daemon
  interpreter:
    ParentImage|contains: /python
    ParentCommandLine|contains: ' -m service'
  child:
    Image|endswith: /bin/sh
  condition: (direct or interpreter) and child
"""
    results = SigmaTranspiler().transpile(raw, ["elastic_eql", "sentinel_kql", "crowdstrike_cql"])
    platform = "macos" if product == "osx" else product
    eql = results["elastic_eql"].query or ""
    assert eql.startswith(f'process where host.os.type:"{platform}" and (')
    assert " or " in eql and eql.endswith(")")
    kql = results["sentinel_kql"].query or ""
    assert kql.startswith("DeviceProcessEvents\n")
    for alias, prefix in [("HecateProcessPath", ""), ("HecateParentPath", "InitiatingProcess")]:
        assert f"extend {alias} = iff(isempty({prefix}FolderPath)" in kql
        assert f'{prefix}FolderPath endswith_cs strcat("/", {prefix}FileName)' in kql
        assert f'strcat(trim_end("/+", {prefix}FolderPath), "/", {prefix}FileName)' in kql
    assert 'HecateProcessPath endswith "/bin/sh"' in kql
    assert 'HecateParentPath endswith "/daemon"' in kql
    cql = results["crowdstrike_cql"].query or ""
    assert cql == "" and results["crowdstrike_cql"].unmapped_fields == ["ParentCommandLine"]
    raw = raw.replace("ParentCommandLine", "CommandLine")
    cql = SigmaTranspiler().transpile(raw, ["crowdstrike_cql"])["crowdstrike_cql"].query or ""
    assert "(ParentBaseFileName=/^daemon$/i or (ParentBaseFileName=/^python/i CommandLine=" in cql
    assert r"ImageFileName=/\/bin\/sh$/i" in cql


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_cql_rejects_parent_directory_constraints() -> None:
    raw = """title: Parent directory
logsource: {category: process_creation, product: linux}
detection:
  parent:
    ParentImage|endswith: /opt/daemon
  condition: parent
"""
    result = SigmaTranspiler().transpile(raw, ["crowdstrike_cql"])["crowdstrike_cql"]
    assert not result.success and "parent directory" in result.error_message


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
def test_ip_lists_keep_exact_matching_and_port_scope() -> None:
    raw = """title: Address alternatives
logsource: {category: network_connection, product: macos}
detection:
  hosts:
    DestinationIp: ['192.0.2.1', '192.0.2.2']
  restricted:
    DestinationIp: '192.0.2.3'
    DestinationPort: 443
  condition: hosts or restricted
"""
    results = SigmaTranspiler().transpile(raw, ["crowdstrike_cql", "sentinelone_s1ql", "elastic_eql"])
    s1 = results["sentinelone_s1ql"].query or ""
    assert 'DstIP = "192.0.2.1" OR DstIP = "192.0.2.2"' in s1
    assert "DstIP In Contains" not in s1
    assert "ObjectType In (" in s1
    cql = results["crowdstrike_cql"].query or ""
    assert r"or (RemoteAddressIP4=/^192\.0\.2\.3$/i RemotePort=443)" in cql
    eql = results["elastic_eql"].query or ""
    assert eql.startswith('network where host.os.type:"macos" and (')
    assert ' or (cidrMatch(destination.ip, "192.0.2.3/32") and destination.port==443))' in eql


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
@pytest.mark.parametrize("flag", ["", "i"])
def test_explicit_regex_case_matches_sigma_across_web_targets(flag: str) -> None:
    modifier = "|i" if flag else ""
    raw = f"""title: Cookie key
logsource: {{category: webserver}}
detection:
  selection:
    cs-user-agent|re{modifier}: '^Token$'
  condition: selection
"""
    results = SigmaTranspiler().transpile(raw, native_fields=["cs-user-agent"])
    op = "regex~" if flag else "regex"
    assert results["elastic_eql"].query == f'web where user_agent.original {op} "Token"'
    assert results["rapid7_leql"].query == f"where(cs-user-agent=/^Token$/{flag})"
    assert results["crowdstrike_cql"].query == f'"cs-user-agent"=/^Token$/{flag}'
    prefix = "(?i)" if flag else ""
    assert f'regex cs-user-agent="{prefix}^Token$"' in (results["splunk_spl"].query or "")


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="requires pySigma")
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"^Token$", r"Token"),
        (r"^foo", r"foo.*"),
        (r"foo$", r".*foo"),
        (r"cost\$", r".*cost\$.*"),
        (r"a|b", r".*a.*|.*b.*"),
        (r"^a|b$", r"a.*|.*b"),
        (r"^(a|b)$", r"(a|b)"),
        (r"foo(,| |$)", r".*foo((,| ).*)?"),
    ],
)
def test_sigma_re_to_fullmatch_preserves_substring_and_branch_semantics(raw: str, expected: str) -> None:
    from hecate_agent.core.sigma_transpiler import _sigma_re_to_fullmatch

    assert _sigma_re_to_fullmatch(raw) == expected


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_elastic_quoted_direction_values_in_a_list_are_translated_too():
    import yaml

    rule = yaml.safe_dump(
        {
            "title": "Either direction",
            "logsource": {"product": "windows", "category": "network_connection"},
            "detection": {"selection": {"Initiated": ["true", "false"]}, "condition": "selection"},
        }
    )
    result = SigmaTranspiler().transpile(rule, [SigmaTranspiler.TARGET_ELASTIC])[SigmaTranspiler.TARGET_ELASTIC]
    assert result.success, result.error_message
    assert 'network.direction=="egress" or network.direction=="ingress"' in result.query


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_rapid7_quoted_initiated_maps_to_direction_words() -> None:
    rule = """title: Inbound
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Initiated: 'false'
    SourceIp: 198.51.100.1
  condition: selection
"""
    res = SigmaTranspiler().transpile(rule, ["rapid7_leql"])["rapid7_leql"]
    assert res.success, res.error_message
    assert "INBOUND" in (res.query or "") and "false" not in (res.query or "").lower()

    out_rule = rule.replace("'false'", "'true'")
    res_out = SigmaTranspiler().transpile(out_rule, ["rapid7_leql"])["rapid7_leql"]
    assert res_out.success, res_out.error_message
    assert "OUTBOUND" in (res_out.query or "") and "true" not in (res_out.query or "").lower()


@pytest.mark.skipif(not PYSIGMA_AVAILABLE, reason="pySigma not installed")
def test_s1_kql_interior_wildcards_and_cs_hash_prefix() -> None:
    linux_rule = """title: PHP unit
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    Image|endswith: /systemctl
    CommandLine|contains: '*systemctl *php*fpm*/*.service*'
  condition: sel
"""
    out = SigmaTranspiler().transpile(linux_rule, ["sentinelone_s1ql", "sentinel_kql"])
    assert out["sentinelone_s1ql"].success
    assert 'TgtProcCmdLine RegExp "(?i)^.*systemctl .*php.*fpm.*/.*\\\\.service.*$"' in (out["sentinelone_s1ql"].query or "")
    assert 'TgtProcCmdLine = "' not in (out["sentinelone_s1ql"].query or "")
    assert out["sentinel_kql"].success
    assert 'matches regex "(?i).*systemctl .*php.*fpm.*/.*\\\\.service.*"' in (out["sentinel_kql"].query or "")

    win_rule = """title: QuickAssist
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\QuickAssist.exe'
  condition: sel
"""
    cs = SigmaTranspiler().transpile(win_rule, ["crowdstrike_cql"])["crowdstrike_cql"]
    assert cs.success, cs.error_message
    assert "#event_simpleName=/^ProcessRollup2$/i" in (cs.query or "")
    assert "#event_simpleName=/^SyntheticProcessRollup2$/i" in (cs.query or "")
