"""Select narrow Linux review templates from source evidence, never model prose."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any


@dataclass(frozen=True)
class LinuxEvent:
    code: str
    technique: str
    title: str
    question: str
    source: str
    context: str
    kind: str
    selection: str | dict[str, str]
    triage: str
    benign: str
    limits: str
    paths: tuple[str, ...] = ()

    @property
    def category(self) -> str:
        return "process_creation" if self.kind == "process" else "file_event"

    def detection(self) -> dict[str, Any]:
        fields: dict[str, Any] = {"host.id|re": "^.+$"}
        if isinstance(self.selection, dict):
            fields["event.type|re"] = "^start$"
            fields["ParentImage|re"] = "^" + self.selection["process.parent.executable"] + "$"
            fields["Image|re"] = "^" + self.selection["process.executable"] + "$"
        else:
            fields["event.type|re"] = "^deletion$" if self.kind == "delete" else "^(creation|change)$"
            fields["file.type|re"] = "^file$"
            fields["TargetFilename|re"] = "^" + self.selection + "$"
        return {"selection": fields, "condition": "selection"}


@lru_cache(maxsize=1)
def profiles() -> tuple[LinuxEvent, ...]:
    data = files("hecate_agent.data").joinpath("generation/linux.json").read_text(encoding="utf-8")
    return tuple(LinuxEvent(code=k, **v) for k, v in json.loads(data).items())


_SIGNALS = {
    "T1098.004": r"(?:^|[/\s])authorized_keys\b",
    "T1053.003": r"\bcron(?:tab)?\b",
    "T1505.003": r"\b(?:nginx|httpd|apache2|php-fpm)\b",
    "T1543.002": r"\bsystemd\b",
    "T1548.003": r"\bsudoers\b",
    "T1546.004": r"(?:[.]bashrc|/etc/profile|shell startup|[.]zshrc)\b",
    "T1574.006": r"/etc/ld[.]so[.]preload\b",
    "T1685.006": r"(?:/var/log/|\b(?:audit|authentication) logs?\b)",
}
_ACTIONS = {
    "process": r"\b(?:child|children|launch\w*|spawn\w*)\b",
    "delete": r"\b(?:delet\w*|remov\w*)\b",
    "write": r"\b(?:creat\w*|chang\w*|writ\w*|wrote|modif\w*|added|overwr\w*)\b",
}


def _exact_event(text: str) -> LinuxEvent | None:
    """Optional operator-selected paths. Treat each as a literal, never query syntax."""
    from hecate_agent.core import attack_matrix

    tid = r"(T[0-9]{4}(?:[.][0-9]{3})?)"
    path = r"(/[a-zA-Z0-9_./-]{1,240})"
    text = text.strip()
    request = re.fullmatch(rf"Linux {tid} (file write|file deletion|process start) {path}(?: -> {path})?", text)
    # Accept a single concrete source statement. Avoid joining unrelated clauses
    # or reversing the parent and child in prose.
    lineage = re.fullmatch(rf"On Linux, {path} (?:spawned|launched|started) {path} [(]{tid}[)][.]?", text)
    file_event = re.fullmatch(rf"On Linux, (?:the )?file {path} was (written|modified|created|deleted) [(]{tid}[)][.]?", text)
    if request:
        technique, action, first, second = request.groups()
    elif lineage:
        first, second, technique = lineage.groups()
        action = "process start"
    elif file_event:
        first, verb, technique = file_event.groups()
        action = "file deletion" if verb == "deleted" else "file write"
        second = None
    else:
        return None
    if (action == "process start") != bool(second):
        return None
    paths = (first, second) if second else (first,)
    if any(part in {"", ".", ".."} for path in paths for part in path.split("/")[1:]):
        return None
    # No fallback to a made-up ATT&CK mapping when the local STIX catalog is absent.
    if not attack_matrix.is_using_stix():
        return None
    info = attack_matrix.get_technique(technique)
    if not info or "Linux" not in info.get("platforms", []) or attack_matrix.get_superseding_technique_id(technique):
        return None
    identity = " ".join((technique, action, *paths))
    code = "LIN-" + hashlib.sha256(identity.encode()).hexdigest()[:10].upper()
    kind = {"file write": "write", "file deletion": "delete", "process start": "process"}[action]
    if any(p.technique == technique and p.kind != kind for p in profiles()):
        return None
    first_pattern = first.replace(".", "[.]")
    selection: str | dict[str, str] = first_pattern
    if second:
        selection = {"process.parent.executable": first_pattern, "process.executable": second.replace(".", "[.]")}
    target = " → ".join(paths)
    return LinuxEvent(
        code,
        technique,
        f"Linux {action} · {target}",
        f"Which events for {target} lack a matching approved change or expected workflow?",
        "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/",
        "The input supplied this ATT&CK mapping. Verify its behavioral relevance before use.",
        kind,
        selection,
        "Correlate the process identity, service owner, account and host with change records and subsequent activity.",
        "Routine administration, software updates and deployment jobs.",
        "Only the exact supplied path or direct executable pair is covered. A match does not establish intent.",
        paths,
    )


def linux_event(text: str) -> LinuxEvent | None:
    """Require one explicit technique, a Linux event and a matching action.

    Definitions describe investigation scope. They cannot assert that an event
    occurred or authorize deployment. Mixed or negative evidence is not routed.
    """
    if text.strip().startswith("On Linux, ") or re.match(
        r"Linux T[0-9.]+ (?:file write|file deletion|process start) /", text.strip()
    ):
        return _exact_event(text)
    lower = text.casefold()
    ids = set(re.findall(r"\bT[0-9]{4}(?:[.][0-9]{3})?\b", text.upper()))
    if len(ids) != 1 or not re.search(r"\blinux\b", lower):
        return None
    if re.search(r"\b(?:windows|macos|os x|freebsd|darwin|android|ios|esxi)\b", lower):
        return None
    if re.search(r"\b(?:no|never|not|unobserved|ruled out|without|exclude[ds]?|unsupported|denied)\b", lower):
        return None
    technique = ids.pop()
    if {tid for tid, signal in _SIGNALS.items() if re.search(signal, lower)} != {technique}:
        return None
    for profile in profiles():
        if profile.technique != technique:
            continue
        if not re.search(_ACTIONS[profile.kind], lower):
            return None
        if profile.kind == "write" and re.search(_ACTIONS["delete"], lower):
            return None
        if profile.kind == "delete" and re.search(_ACTIONS["write"], lower):
            return None
        if profile.kind == "process":
            if not re.search(r"\b(?:shell|bash|dash|sh)\b", lower) or "process" not in lower:
                return None
        elif not re.search(r"\bfiles?\b", lower):
            return None
        return profile
    return None
