"""The native fields each target has, so a field a converter merely copied is caught.

pySigma leaves a field it cannot map as it is, or prefixes it with
``winlog.event_data.``. The query then parses, runs and matches nothing. After a
conversion, every field of the rule must be in the list for its target.

Each list cites the vendor's own schema. Add a field only from there. Sentinel
and SentinelOne need no list: their pySigma pipelines refuse unknown fields.
"""

from __future__ import annotations

from typing import Any, Dict, FrozenSet, Iterable, List, Optional

from hecate_agent.core.sigma_semantics import SIGMA_FIELDS, WINDOWS_EVENT_FIELDS

_WINDOWS_EVENTS = frozenset(name for names in WINDOWS_EVENT_FIELDS.values() for name in names)
_REGISTRY = ("registry_event", "registry_add", "registry_set", "registry_delete")
_FILE = ("file_event", "file_change", "file_rename", "file_delete")


def _fields(text: str) -> FrozenSet[str]:
    return frozenset(text.split())


# Elastic Common Schema: https://www.elastic.co/docs/reference/ecs/ecs-field-reference
# (checked against github.com/elastic/ecs generated/csv/fields.csv, 9.7.0-dev).
_ECS = _fields(
    """
    cloud.region container.id container.name container.security_context.privileged
    destination.domain destination.ip destination.port dns.answers.data dns.question.name
    event.action event.code event.dataset event.outcome event.provider event.type
    file.code_signature.status file.code_signature.subject_name
    file.hash.md5 file.hash.sha1 file.hash.sha256 file.name file.path
    file.pe.company file.pe.description file.pe.file_version file.pe.imphash
    file.pe.original_file_name file.pe.product file.type
    host.id host.os.type http.request.method http.request.referrer http.response.status_code
    network.direction network.protocol network.transport orchestrator.namespace
    process.command_line process.entity_id process.executable
    process.hash.md5 process.hash.sha1 process.hash.sha256 process.name
    process.parent.command_line process.parent.entity_id process.parent.executable
    process.parent.name process.parent.pid process.pe.company process.pe.description
    process.pe.file_version process.pe.imphash process.pe.original_file_name process.pe.product
    process.pid process.title process.working_directory
    registry.data.strings registry.path service.name source.address source.domain source.ip source.port
    url.domain url.extension url.original url.path url.query
    user.domain user.id user.name user_agent.original
    """
)
# Not ECS. Only legacy Winlogbeat's Sysmon ingest pipeline sets it (github.com/elastic/beats
# x-pack/winlogbeat/module/sysmon/ingest/sysmon.yml); absent from ECS, integrations, and endpoint-package.
_ELASTIC_SYSMON = _fields("file.code_signature.signed")
# Elastic AWS integration, cloudtrail data stream, fields/fields.yml (JSON string keyword, not an object;
# removed when _conf.retain is 'flattened' or 'none'; default 'all' keeps it).
_ELASTIC_CLOUDTRAIL = _fields("aws.cloudtrail.request_parameters")
# Verified post-ingest Microsoft cloud fields from Elastic official docs and
# elastic/integrations ingest pipelines (o365.audit, azure.signinlogs,
# azure.auditlogs, azure.graphactivitylogs). Pre-ingest fields renamed or
# removed during ingest (e.g. o365.audit.Operation -> event.action,
# o365.audit.ClientIP -> client.ip/source.ip, o365.audit.UserAgent ->
# user_agent.original, o365.audit.Workload -> event.provider, SharePoint
# SourceFile*/SourceRelativeUrl -> file.*, TeamName -> group.name,
# azure.signinlogs status.failure_reason/status.additional_details, and
# azure.graphactivitylogs request_uri/user_agent) are excluded so queries match
# indexed documents. Checked against elastic/integrations at 10d7615. Names with a number
# in them, such as target_resources.0.type, are left out: EQL cannot read them as is.
# azure.auditlogs.category is left out because it is always "AuditLogs", and
# additional_details.user_agent because Entra sends a list there, so it is never filled in.
# Bare m365.* is NOT an official Elastic namespace.
_ELASTIC_MICROSOFT_CLOUD = _fields(
    """
    client.address client.ip file.directory file.extension group.name session.id
    source.as.organization.name source.geo.country_iso_code user.email user.target.id
    o365.audit.Actor.ID o365.audit.Actor.Type o365.audit.ActorUserId
    o365.audit.AppAccessContext.AADSessionId o365.audit.AppAccessContext.ClientAppId
    o365.audit.AppAccessContext.ClientAppName o365.audit.AppAccessContext.UniqueTokenId
    o365.audit.ApplicationDisplayName o365.audit.ApplicationId
    o365.audit.ChannelName
    o365.audit.ClientAppId o365.audit.ErrorNumber o365.audit.ItemType
    o365.audit.LogonError o365.audit.ObjectId o365.audit.RecordType
    o365.audit.ResultStatus o365.audit.Site o365.audit.SiteUrl
    o365.audit.Target.ID o365.audit.Target.Type o365.audit.TargetContextId
    o365.audit.TargetUserOrGroupName o365.audit.TeamGuid
    o365.audit.UserId o365.audit.UserKey o365.audit.UserType
    o365.audit.WebId
    azure.signinlogs.caller_ip_address azure.signinlogs.category azure.signinlogs.identity
    azure.signinlogs.operation_name azure.signinlogs.properties.app_display_name
    azure.signinlogs.properties.app_id azure.signinlogs.properties.client_app_used
    azure.signinlogs.properties.conditional_access_status
    azure.signinlogs.properties.device_detail.browser
    azure.signinlogs.properties.device_detail.operating_system
    azure.signinlogs.properties.is_interactive azure.signinlogs.properties.resource_display_name
    azure.signinlogs.properties.resource_id
    azure.signinlogs.properties.status.error_code
    azure.signinlogs.properties.user_display_name azure.signinlogs.properties.user_id
    azure.signinlogs.properties.user_principal_name azure.signinlogs.properties.user_type
    azure.signinlogs.result_description azure.signinlogs.result_type
    azure.signinlogs.properties.authentication_protocol azure.signinlogs.properties.authentication_requirement
    azure.signinlogs.properties.device_detail.device_id azure.signinlogs.properties.device_detail.is_managed
    azure.signinlogs.properties.incoming_token_type azure.signinlogs.properties.risk_level_during_signin
    azure.signinlogs.properties.risk_state o365.audit.ExternalAccess o365.audit.Parameters.AccessRights
    o365.audit.Parameters.ForwardAsAttachmentTo o365.audit.Parameters.ForwardTo o365.audit.Parameters.RedirectTo
    azure.auditlogs.properties.category azure.auditlogs.properties.result_reason
    azure.auditlogs.operation_name
    azure.auditlogs.properties.activity_display_name
    azure.auditlogs.properties.additional_details.key
    azure.auditlogs.properties.additional_details.value
    azure.auditlogs.properties.initiated_by.app.appId
    azure.auditlogs.properties.initiated_by.app.displayName
    azure.auditlogs.properties.initiated_by.app.servicePrincipalId
    azure.auditlogs.properties.initiated_by.app.servicePrincipalName
    azure.auditlogs.properties.initiated_by.user.displayName
    azure.auditlogs.properties.initiated_by.user.id
    azure.auditlogs.properties.initiated_by.user.ipAddress
    azure.auditlogs.properties.initiated_by.user.userPrincipalName
    azure.graphactivitylogs.category azure.graphactivitylogs.operation_name
    azure.graphactivitylogs.properties.app_id
    azure.graphactivitylogs.properties.client_auth_method
    azure.graphactivitylogs.properties.identity_provider
    azure.graphactivitylogs.properties.roles
    azure.graphactivitylogs.properties.scopes azure.graphactivitylogs.properties.service_principal_id
    azure.graphactivitylogs.properties.sign_in_activity_id
    azure.graphactivitylogs.properties.token_issued_at
    azure.graphactivitylogs.result_signature
    o365.audit.ExtendedProperties.RequestType azure.signinlogs.properties.device_detail.is_compliant
    azure.signinlogs.properties.device_detail.trust_type azure.signinlogs.properties.unique_token_identifier
    azure.graphactivitylogs.properties.c_sid
    """
) | _fields(
    # Not defined by the integration, but Elastic stores what it does not define, and its own
    # production rules use these (github.com/elastic/detection-rules at ac02ecf).
    """
    o365.audit.ChatThreadId o365.audit.CommunicationType o365.audit.ParticipantInfo.HasForeignTenantUsers
    o365.audit.ParticipantInfo.HasGuestUsers o365.audit.ParticipantInfo.HasOtherGuestUsers
    o365.audit.ParticipantInfo.ParticipatingDomains o365.audit.ResourceTenantId
    azure.signinlogs.properties.app_owner_tenant_id azure.signinlogs.properties.original_transfer_method
    azure.signinlogs.properties.session_id
    azure.graphactivitylogs.properties.c_idtyp azure.graphactivitylogs.properties.user_principal_object_id
    """
)
# The general fields each Microsoft log fills in, so that a hunt does not wait for one that is always
# empty. From the pipelines above and the 564 events Elastic tests them with, at 10d7615.
_EVERY_MICROSOFT_LOG = _fields(
    """
    @timestamp client.ip event.action event.dataset event.outcome source.as.organization.name
    source.geo.country_iso_code source.ip user.id
    """
)
MICROSOFT_LOG_FIELDS = {
    "o365.audit": _EVERY_MICROSOFT_LOG
    | _fields(
        """
        client.address destination.domain destination.ip event.category event.code event.provider event.type
        file.directory file.extension file.hash.md5 file.hash.sha1 file.hash.sha256 file.name file.path group.name
        host.id host.os.type process.name session.id source.domain source.port url.domain url.original user.domain
        user.email user.name user.target.id user_agent.original
        """
    ),
    "azure.signinlogs": _EVERY_MICROSOFT_LOG
    | _fields("event.category event.type service.name source.address user.domain user.email user.name user_agent.original"),
    "azure.auditlogs": _EVERY_MICROSOFT_LOG | _fields("source.address user.name"),
    "azure.graphactivitylogs": _EVERY_MICROSOFT_LOG
    | _fields(
        """
        cloud.region event.category event.type http.request.method http.response.status_code session.id source.address
        url.domain url.extension url.original url.path url.query user_agent.original
        """
    ),
}
# Windows Security events, by the names the events themselves use:
# https://learn.microsoft.com/windows/security/threat-protection/auditing
_SECURITY_EVENTS = _WINDOWS_EVENTS | _fields(
    """
    AttributeLDAPDisplayName AttributeValue AuthenticationPackageName IpAddress LogonType MemberSid ObjectDN
    Properties Status SubStatus SubjectLogonId SubjectUserName TargetLogonId TargetSid TargetUserName TargetUserSid
    WorkstationName
    """
)
# Elastic System (security) and Windows (sysmon_operational) integrations,
# fields/winlog.yml. The Sysmon pipeline removes QueryResults, Hashes, Details,
# TargetObject and Initiated from event_data, so they are not listed.
# Note: system.security/standard.yml and windows.forwarded/security_standard.yml
# remove ProcessId, ProcessName, IpAddress and WorkstationName across 80+ event IDs
# (moved to process.pid, process.executable, source.ip, source.domain); they remain
# here for untransformed Winlogbeat/AD schemas and Sigma conversion callers.
_ELASTIC_EVENT_DATA = frozenset(
    f"winlog.event_data.{name}"
    for name in _fields(
        """
        CallTrace EventType GrantedAccess IntegrityLevel LogonId Signature SignatureStatus TargetImage
        """
    )
    | (_SECURITY_EVENTS - {"EventID", "Channel", "Provider_Name"})
) | _fields("winlog.channel winlog.provider_name winlog.logon.id")

# CrowdStrike Falcon Data Replicator event fields, as pySigma's CrowdStrike
# pipeline names them (sigma.pipelines.crowdstrike) and as documented in Falcon's
# Events Data Dictionary.
_CS_EVENT = _fields("event_simpleName #event_simpleName event_platform")
_CROWDSTRIKE: Dict[str, FrozenSet[str]] = {
    "process_creation": _CS_EVENT
    | _fields(
        "CommandLine ComputerName ImageFileName IntegrityLevel OriginalFilename ParentBaseFileName "
        "RawProcessId SHA256HashData UserName"
    ),
    "network_connection": _CS_EVENT | _fields("ContextBaseFileName LocalAddressIP4 LocalPort RemoteAddressIP4 RemotePort"),
    "dns_query": _CS_EVENT | _fields("ContextBaseFileName DomainName IP4Records IP6Records RemoteAddressIP4 RequestType"),
    "image_load": _CS_EVENT | _fields("ImageFileName MD5HashData SHA256HashData TargetImageFileName"),
    **{name: _CS_EVENT | _fields("TargetFileName") for name in _FILE},
}

# Rapid7 log entry schemas, one per log type:
# https://log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json
_RAPID7: Dict[str, FrozenSet[str]] = {
    # process_start_event
    "process_creation": _fields(
        """
        parent_process.cmd_line parent_process.exe_path parent_process.pid parent_process.username
        process.cmd_line process.exe_file.description process.exe_file.hashes.md5 process.exe_file.hashes.sha1
        process.exe_file.hashes.sha256 process.exe_file.orig_filename process.exe_file.product_name
        process.exe_file.version process.exe_path process.pid process.username process.working_dir
        """
    ),
    # firewall
    "network_connection": _fields(
        "destination_address destination_port direction source_address source_port transport_protocol user"
    ),
    # dns
    "dns_query": _fields("query user"),
    # file_modification
    "file_event": _fields("file_path user"),
    # asset_auth
    "authentication": _fields("destination_account source_asset source_asset_address"),
    # web_proxy
    "proxy": _fields("destination_ip http_method source_ip url url_host url_path url_query user_agent"),
}

# Splunk indexes Windows XML events under their own names. Sysmon schema:
# https://learn.microsoft.com/sysinternals/downloads/sysmon, extracted by the Splunk
# Add-on for Sysmon and the one for Sysmon for Linux. There is no Sysmon for macOS.
_SYSMON_CATEGORIES = {
    "process_creation": "process_creation",
    "network_connection": "network_connection",
    "dns_query": "dns_query",
    "image_load": "image_load",
    "process_access": "process_access",
    **{name: "registry_event" for name in _REGISTRY},
    **{name: "file_event" for name in _FILE},
}
_SPLUNK_EVENT = _fields("source sourcetype EventCode EventID")


def _native(target: str, category: str, product: str) -> Optional[FrozenSet[str]]:
    """The fields ``target`` has for a log source, or None when its pipeline checks them."""
    windows = product in ("windows", "")
    if target == "elastic_eql":
        fields = _ECS
        if windows:
            fields = fields | _ELASTIC_SYSMON | _ELASTIC_EVENT_DATA
        return fields | _ELASTIC_CLOUDTRAIL | _ELASTIC_MICROSOFT_CLOUD if category == "cloud_audit" else fields
    if target == "crowdstrike_cql":
        return _CROWDSTRIKE.get(category, frozenset())
    if target == "rapid7_leql":
        return _RAPID7.get("file_event" if category in _FILE else category, frozenset())
    if target == "splunk_spl":
        fields = _SPLUNK_EVENT
        if category in _SYSMON_CATEGORIES and product not in ("macos", "osx"):
            fields = fields | frozenset(SIGMA_FIELDS[_SYSMON_CATEGORIES[category]])
        if product == "windows":  # Security events, Splunk Add-on for Windows (XmlWinEventLog)
            fields = fields | _SECURITY_EVENTS
        return fields
    return None


class UnmappedFields(ValueError):
    """A converted rule uses names the target does not have."""

    def __init__(self, fields: List[str], message: str = "") -> None:
        self.fields = fields
        super().__init__(message or f"no field mapping for {', '.join(fields)}")


def require_native_fields(
    target: str, category: Any, product: Any, fields: Iterable[Any], declared: Iterable[str] = ()
) -> None:
    """Raise when a converted rule still uses a field that ``target`` does not have.

    ``declared`` are fields the deployment itself is known to have.
    """
    native = _native(target, str(category or "").lower(), str(product or "").lower())
    if native is None:
        return
    native = native.union(declared)
    unknown = dict.fromkeys(str(name) for name in fields if name and str(name) not in native)
    if unknown:
        raise UnmappedFields([name.removeprefix("winlog.event_data.") for name in unknown])
