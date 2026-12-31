"""A field that a target does not have never reaches a query that is called converted."""

import pytest
import yaml

from hecate_agent.agents.llm.sigma.logsources import _LOGSOURCE_FIELDS
from hecate_agent.core.sigma_transpiler import SigmaTranspiler


def convert(category, selection, target, product=None, declared=()):
    source = {"category": category, **({"product": product} if product else {})}
    rule = {"title": "T", "logsource": source, "detection": {"s": selection, "condition": "s"}}
    return SigmaTranspiler().transpile(yaml.safe_dump(rule), [target], declared)[target]


@pytest.mark.parametrize("category", sorted(_LOGSOURCE_FIELDS))
@pytest.mark.parametrize("product", [None, "windows", "linux", "macos"])
def test_an_unknown_field_fails_everywhere(category, product):
    for target in SigmaTranspiler.SUPPORTED_TARGETS:
        result = convert(category, {"NotARealField": "x"}, target, product)
        assert not result.success and result.query is None, (target, result.query)


@pytest.mark.parametrize(
    "category, selection, expected",
    [
        ("process_creation", {"OriginalFileName": "a.exe"}, "process.exe_file.orig_filename"),
        ("network_connection", {"Protocol": "tcp"}, "transport_protocol"),
        ("network_connection", {"Initiated": False}, "direction=/^INBOUND$/i"),
        ("file_event", {"TargetFilename": "a"}, "file_path"),
        ("proxy", {"cs-host": "a.example"}, "url_host"),
    ],
)
def test_rapid7_uses_its_published_names(category, selection, expected):
    assert expected in convert(category, selection, "rapid7_leql").query


def test_rapid7_refuses_what_a_log_type_does_not_record():
    assert convert("network_connection", {"Image": "a.exe"}, "rapid7_leql").status == "unmapped_fields"
    assert convert("registry_event", {"TargetObject": "a"}, "rapid7_leql").status == "unmapped_fields"


def test_elastic_searches_registry_values_where_they_are_stored():
    found = convert("registry_event", {"Details": "DWORD (0x0000000a)"}, "elastic_eql", "windows")
    assert 'registry.data.strings:"10"' in found.query
    assert convert("registry_event", {"Details|contains": "DWORD (0x"}, "elastic_eql", "windows").status == "unsupported"


@pytest.mark.parametrize(
    "category, product, selection, expected",
    [
        ("cloud_audit", "aws", {"awsRegion": "us-east-1"}, "cloud.region"),
        ("container_runtime", None, {"ContainerName": "a"}, "container.name"),
        ("network_connection", "freebsd", {"DestinationPort": [80, 443]}, "destination.port"),
        ("authentication", None, {"TargetUserName": "a"}, "winlog.event_data.TargetUserName"),
        ("proxy", None, {"c-uri-query": "a"}, "url.query"),
    ],
)
def test_elastic_uses_documented_names(category, product, selection, expected):
    result = convert(category, selection, "elastic_eql", product)
    assert result.success and expected in result.query, result.error_message


def test_only_the_caller_can_declare_a_field():
    source = {"asset.class": "server"}
    assert convert("process_creation", source, "splunk_spl").unmapped_fields == ["asset.class"]
    assert convert("process_creation", source, "splunk_spl", declared=["asset.class"]).success
    assert not convert("process_creation", source, "splunk_spl").success  # the cache keeps them apart


def test_verified_microsoft_cloud_fields_are_included_for_cloud_audit_only():
    from hecate_agent.core.native_fields import _native

    cloud = _native("elastic_eql", "cloud_audit", "windows")
    proc = _native("elastic_eql", "process_creation", "windows")
    assert cloud is not None and proc is not None
    expected = {
        "o365.audit.SiteUrl",
        "azure.signinlogs.properties.status.error_code",
        "azure.auditlogs.properties.initiated_by.user.userPrincipalName",
        "azure.graphactivitylogs.properties.app_id",
        "client.ip",
    }
    assert expected <= cloud
    assert "o365.audit.SiteUrl" not in proc
    # Moved during ingest, or not defined by the integration at all.
    for name in (
        "o365.audit.Operation",
        "o365.audit.ChatThreadId",
        "azure.signinlogs.properties.status.failure_reason",
        "azure.auditlogs.result",
        "azure.graphactivitylogs.properties.request_uri",
    ):
        assert name not in cloud
    # Bare m365.* and unverified raw MS names must stay excluded.
    assert not any(name.startswith("m365.") for name in cloud)
    assert "azure.signinlogs.properties.ip_address" not in cloud
    assert "azure.graphactivitylogs.properties.response_status_code" not in cloud
