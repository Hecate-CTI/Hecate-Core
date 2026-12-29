"""Compile bounded enterprise behaviors from a source passage into review candidates."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

import yaml
from sigma.collection import SigmaCollection

# All cues must occur in one statement. An ATT&CK label is optional corroboration.
_CUES = {
    "WIN-01": (
        r"(?:office|winword|word|excel|powerpoint|onenote|msaccess)\b.{0,64}\b(?:spawn\w*|launch\w*|start\w*|child)\b.{0,64}\b(?:powershell|cmd|pwsh|wscript|cscript|interpreter)",
    ),
    "WIN-02": (
        r"powershell|pwsh|wscript|cscript|script hosts?",
        r"scripts?|ps1|vbs|wsf|js",
        r"(?:from|under|in|within|the|user) (?:the )?downloads|downloads (?:directory|folder)|local temp|(?<=\\)downloads",
    ),
    "WIN-03": (
        r"rundll32|regsvr32",
        r"dlls?",
        r"(?:from|under|in|within|the|user) (?:the )?downloads|downloads (?:directory|folder)|local temp|(?<=\\)downloads",
    ),
    "WIN-04": (
        r"defender",
        r"disabl\w*|turned off",
        r"protection|antivirus|real.time monitoring|virus scanning|5001|5010|5012",
    ),
    "AD-01": (
        r"add(?:ed|ing|ition|s)?|join(?:ed|ing|s)?",
        r"domain admins|enterprise admins|schema admins|privileged (?:ad |directory )groups?",
    ),
    "AD-02": (
        r"domain|active directory",
        r"logons?|logins?|logged on|4624",
        r"outside|unapproved|unexpected",
        r"sources?|ipv4|addresses?",
    ),
    "AD-03": (
        r"4662|directory|domain",
        r"replication|replicating directory changes",
        r"rights?|4662|permissions?|used|performed|executed",
    ),
    "AD-04": (
        r"5136|active directory|ad",
        r"add(?:ed|ing|ition|s)?",
        r"delegation|msds-allowedtodelegateto|msds-allowedtoactonbehalfofotheridentity",
    ),
    "M365-01": (r"exchange|office 365|microsoft 365|m365|inbox rule\w*", r"forward\w*|redirect\w*", r"external|outside"),
    "M365-02": (
        r"microsoft graph|graph api",
        r"grant\w*|consent\w*|assign\w*",
        r"mail\.readwrite|rolemanagement\.readwrite\.directory",
    ),
    "M365-03": (
        r"entra|azure ad|microsoft 365|m365",
        r"regist\w* (?:\w+ ){0,3}(?:mfa|security info\w*)\b.{0,80}\b(?:followed by|then|before|later).{0,80}?risk\w*.{0,40}?sign[ -]?in",
        r"success\w*",
    ),
    "M365-04": (
        r"entra|azure ad|microsoft 365|m365",
        r"global administrator|privileged role administrator",
        r"grant\w*|activat\w*|assign\w*|add\w*",
    ),
    "RANS-01": (r"vss|wbengine", r"registry|sysmon|start value", r"disabled|disabling|disable"),
    "RANS-02": (
        r"(?:network logons?|4624)\b.{0,80}\b(?:followed by|then|before|later).{0,80}?(?:service install\w*|install\w* (?:a )?(?:new )?service|4697)",
        r"hosts?|destinations?|servers?|targets?",
    ),
    "RANS-03": (
        r"shared|unc|shares",
        r"files?",
        r"writ\w*|chang\w*|modif\w*",
        r"burst\w*|rapid\w*|many|multiple|numerous",
        r"folders?|directories",
    ),
}


@dataclass(frozen=True)
class EnterpriseRule:
    code: str
    profile: str
    title: str
    techniques: tuple[str, ...]
    fields: tuple[str, ...]
    eql: str
    sigma: str | None
    values: tuple[str, ...] = ()


@lru_cache(maxsize=1)
def _specs() -> dict[str, Any]:
    return dict(json.loads(files("hecate_agent.data").joinpath("generation/enterprise.json").read_text(encoding="utf-8")))


_EXE = r"([A-Za-z0-9_][A-Za-z0-9_-]{0,62}\.exe)"
_PROCESS = re.compile(
    rf"(?:On Windows, |Windows: |On a Windows workstation, |The Windows process ){_EXE} (spawned|launched|started) {_EXE}[.]?",
    re.I | re.ASCII,
)


def process_pair(text: str) -> tuple[str, str, str] | None:
    match = _PROCESS.fullmatch(text.strip())
    if match:
        return match[1], match[2], match[3]
    return None


def specific_event(text: str) -> tuple[str, tuple[str, ...]] | None:
    """Constrained names only. Do not accept paths, commands or query fragments."""
    if pair := process_pair(text):
        return "WIN-01", (pair[0], pair[2])
    for code, pattern in (
        ("AD-01", r"Active Directory: (?:a )?member (?:was )?added to (?:the )?group (?:with )?RID ([1-9][0-9]{0,8})"),
        (
            "M365-02",
            r"Microsoft Graph: (?:an )?application (?:was )?granted (?:the )?permission ([A-Za-z][A-Za-z0-9]{0,40}(?:\.[A-Za-z][A-Za-z0-9]{0,40}){1,5})",
        ),
        (
            "RANS-01",
            r"Windows: (?:the )?backup service ([a-zA-Z][a-zA-Z0-9_-]{0,62}) (?:was )?disabled (?:in|via) (?:the )?registry",
        ),
    ):
        if m := re.fullmatch(pattern + r"[.]?", text, re.I | re.ASCII):
            return code, m.groups()
    return None


def _route(text: str) -> tuple[str, tuple[str, ...]] | None:
    text = text.strip()
    if not text or len(text) > 65536:
        return None
    if text.endswith("?") or text.startswith(("`", "{", "<", ">")):
        return None
    if exact := specific_event(text):
        return exact
    if text.lower().startswith(("on windows, ", "windows: ", "microsoft graph: ", "active directory: ")):
        return None
    body = re.sub(r"\[([^\]\n]{1,200})\]\(https?://[^)\s]+\)", r"\1", text, flags=re.I)
    body = re.sub(r"https?://\S+|\(Citation:[^)]*\)", " ", body, flags=re.I)
    body = re.sub(r"\[([^\]\n]{1,200})\]\(/[^)]*\)", r"\1", body)
    if re.search(
        r"\b(?:patch|recommendations?|mitigations?|remediation|enforce|should|monitor for|how to|cmdline|contains|linux|macos|android|ios|never|no|not|without|missing|failed|blocked|prevented|denied|unsupported|excluded?|unconfirmed|ruled out|could|may|might|can|capable|capability|capabilities|would|possibly|hypothetical|alleged|unsuccessful|simulation|mitigation|prevent|should|avoid|indirect|local groups?|local system accounts?|attempted to|only|instead|except)\b|n['’]t\b",
        body,
        re.I,
    ):
        return None
    tags = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", body.upper()))
    hits = set()
    for sentence in re.split(r"[.!?](?:\s|$)|[;\n]", body.lower()):
        if len(sentence) > 750:
            return None
        if re.search(r"\b(?:used|performed|executed|conducted)\b.{0,75}\bdcsync\b", sentence):
            hits.add("AD-03")
        for code, cues in _CUES.items():
            if all(re.search(r"\b(?:" + cue + r")\b", sentence) for cue in cues):
                hits.add(code)
    if len(hits) != 1:
        return None
    code = hits.pop()
    if code == "WIN-04" and re.search(r"scanning of|exclusions?|downloaded files", body, re.I):
        return None
    if tags and tags != set(_specs()[code]["techniques"]):
        return None
    return code, ()


def ecs_field(name: str) -> str:
    known = {
        "EventID": "event.code",
        "Channel": "winlog.channel",
        "Provider_Name": "winlog.provider_name",
        "ParentImage": "process.parent.executable",
        "Image": "process.executable",
        "CommandLine": "process.command_line",
    }
    if name.startswith(("m365.", "event.")):
        return name
    return known.get(name, "winlog.event_data." + name)


def _predicate(key: str, value: Any) -> str:
    """Render the closed set of Sigma operators in these ECS mappings."""
    field, _, modifier = key.partition("|")
    field = ecs_field(field)
    if modifier in {"re|i", "re"}:
        # EQL matches whole terms. Sigma regexes search substrings by default.
        pattern = str(value)
        pattern = pattern[1:] if pattern.startswith("^") else ".*" + pattern
        if pattern.endswith("(,| |$)"):
            pattern = pattern[:-7] + "((,| ).*)?"
        else:
            pattern = pattern[:-1] if pattern.endswith("$") else pattern + ".*"
        op = "regex~" if modifier == "re|i" else "regex"
        return f"{field} {op} " + json.dumps(pattern.replace('"', r"\""))
    if modifier not in {"", "endswith", "contains"}:
        raise ValueError("Unsupported profile operator")
    vals = value if isinstance(value, list) else [value]
    literals = [json.dumps(("*" if modifier else "") + str(v) + ("*" if modifier == "contains" else "")) for v in vals]
    return field + " : " + (literals[0] if len(vals) == 1 else "(" + ", ".join(literals) + ")")


def _render(doc: dict[str, Any]) -> str:
    """Preserve the pilot's event family, raw ECS paths and process start constraint."""
    source = doc["logsource"]
    prefix = "any where "
    if source.get("category") == "process_creation":
        prefix = 'process where event.type == "start" and '
    if source["product"] == "windows":
        prefix += 'host.os.type : "windows" and '
    det = doc["detection"]
    parts = det["condition"].split()
    if not parts or len(parts) % 2 == 0 or any(op not in {"and", "or"} for op in parts[1::2]):
        raise ValueError("Unsupported profile condition")
    for i in range(0, len(parts), 2):
        terms = det[parts[i]]
        parts[i] = "(" + " and ".join(_predicate(k, v) for k, v in terms.items()) + ")"
    return prefix + "(" + " ".join(parts) + ")"


def enterprise_rule(text: str) -> EnterpriseRule | None:
    route = _route(text)
    if not route:
        return None
    profile, values = route
    code, spec = _definition(profile, values)
    title, doc = spec["title"], spec.get("sigma")
    eql = spec.get("native", "")
    sigma = None
    if doc:
        doc.update(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(doc, sort_keys=True))), status="experimental", author="Hecate"
        )
        doc["x_hecate_profile"] = {"id": profile, "values": list(values)}
        sigma = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
        SigmaCollection.from_yaml(sigma)
        from hecate_agent.core.sigma_transpiler import SigmaTranspiler

        result = SigmaTranspiler().transpile(sigma, ["elastic_eql"])["elastic_eql"]
        if not result.success or not result.query:
            raise ValueError(f"Failed enterprise translation for {code}")
        eql = result.query
    if not eql:
        raise ValueError("Missing profile query")
    return EnterpriseRule(code, profile, title, tuple(spec["techniques"]), tuple(spec["fields"]), eql, sigma, values)


def _definition(profile: str, values: tuple[str, ...]) -> tuple[str, dict[str, Any]]:
    spec = deepcopy(_specs()[profile])
    code = profile
    title = spec["title"]
    doc = spec.get("sigma")
    eql = spec.get("native", "")
    if values:
        suffix = hashlib.sha256(json.dumps([profile, *values]).lower().encode()).hexdigest()[:10].upper()
        code = profile.replace("RANS", "REC") + "-" + suffix
        if profile == "WIN-01":
            title = f"Windows direct child process · {values[0]} → {values[1]}"
            det = doc["detection"]
            det["office"] = {"ParentImage|endswith": "\\" + values[0]}
            det["interpreter"] = {"Image|endswith": "\\" + values[1]}
            doc["detection"] = {"parent": det["office"], "child": det["interpreter"], "condition": "parent and child"}
            doc["references"] = []
            doc["tags"] = []
            spec["techniques"] = []
        elif profile == "AD-01":
            title = f"Directory group membership addition · RID {values[0]}"
            doc["detection"]["selection"]["TargetSid|re|i"] = r"^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-" + values[0] + "$"
            doc["tags"] = []
            spec["techniques"] = []
        elif profile == "M365-02":
            title = f"Microsoft Graph application permission grant · {values[0]}"
            grant = doc["detection"]["selection1"]
            grant["m365.permission"] = values[0]
            doc["detection"] = {"application": grant, "condition": "application"}
        else:
            title = "Disabled backup service configuration · " + values[0]
            if eql.count("(VSS|wbengine)") != 1:
                raise ValueError("Service template changed")
            eql = eql.replace("(VSS|wbengine)", values[0])
        if doc:
            doc.update(
                title=title,
                description=title + ". Verify ownership and approval before escalation.",
                falsepositives=["Approved administrative changes and automation"],
            )
            for key in ("tags", "references"):
                if not doc.get(key):
                    doc.pop(key, None)
    spec.update(title=title, native=eql)
    return code, spec


def profile_eql(doc: dict[str, Any]) -> str:
    """Only apply the pilot field mapping to a verified, unmodified profile."""
    marker = doc["x_hecate_profile"]
    if not isinstance(marker, dict) or set(marker) != {"id", "values"}:
        raise ValueError("Invalid profile metadata")
    name, values = marker["id"], marker["values"]
    if not isinstance(name, str) or name not in _specs() or not isinstance(values, list):
        raise ValueError("Unknown profile")
    if values:
        forms = {
            "WIN-01": "On Windows, {} launched {}",
            "AD-01": "Active Directory: member added to group RID {}",
            "M365-02": "Microsoft Graph: application granted permission {}",
        }
        if name not in forms or len(values) != forms[name].count("{}") or not all(isinstance(v, str) for v in values):
            raise ValueError("Invalid profile parameters")
        if specific_event(forms[name].format(*values)) != (name, tuple(values)):
            raise ValueError("Invalid profile literals")
    _, spec = _definition(name, tuple(values))
    expected = spec.get("sigma")
    if not expected or any(doc.get(k) != expected[k] for k in ("logsource", "detection")):
        raise ValueError("Profile semantics changed. Review the mapping before translation")
    return _render(expected)
