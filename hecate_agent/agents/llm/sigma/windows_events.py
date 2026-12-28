"""Windows event evidence for the Sigma generator.

The category names here choose a generator. Security audit rules are written
with Sigma's Windows/security logsource, never with a made-up Sigma category.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WindowsEvent:
    technique: str
    channel: str
    provider: str
    codes: tuple[int, ...]


_SECURITY = "Microsoft-Windows-Security-Auditing"
EVENTS = {
    "process_access": WindowsEvent(
        "T1003.001",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-Sysmon",
        (10,),
    ),
    "windows_file_read": WindowsEvent("T1555.003", "Security", _SECURITY, (4663,)),
    "windows_registry_value": WindowsEvent("T1547.001", "Security", _SECURITY, (4657,)),
    "windows_task_change": WindowsEvent("T1053.005", "Security", _SECURITY, (4698, 4702)),
}

# Windows paths are case insensitive. Spell out both cases in character
# classes too: Lucene's regex~ does not fold every character range.
_PROFILE = r'[A-Za-z]:\\Users\\[^\\":]+\\'
_CHROME = r"\\Google\\Chrome\\Application\\chrome\.exe"
_RUN_KEY = (
    r"\\REGISTRY\\(MACHINE|USER\\S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+)" r"\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
)


@dataclass(frozen=True)
class EventRule:
    codes: tuple[int, ...]
    title: str
    description: str
    falsepositives: str
    patterns: dict[str, str]

    def detection(self, category: str) -> dict[str, Any]:
        event = EVENTS[category]
        selection: dict[str, Any] = {
            "Channel": event.channel,
            "Provider_Name": event.provider,
            "EventID": self.codes[0] if len(self.codes) == 1 else list(self.codes),
        }
        selection.update({field + "|re|i": "^" + pattern + "$" for field, pattern in self.patterns.items()})
        if category == "windows_file_read":
            selection["ObjectType"] = "File"
            installed = r"[A-Za-z]:\\Program Files( \(x86\))?" + _CHROME
            personal = _PROFILE + r"AppData\\Local" + _CHROME
            return {
                "selection": selection,
                "filter_browser": {"ProcessName|re|i": f"^({installed}|{personal})$"},
                "condition": "selection and not filter_browser",
            }
        return {"selection": selection, "condition": "selection"}


def event_rules(text: str, platforms: list[str]) -> dict[str, EventRule]:
    """Require both a documented event and its behavior in the original report."""
    if platforms and "windows" not in {p.strip().lower() for p in platforms}:
        return {}
    evidence = re.sub(r"https?://\S+", "", text.casefold())
    if not platforms and not re.search(r"\b(?:windows|sysmon)\b", evidence):
        return {}
    # Do not treat a URL path, a date, or an example of missing data as a source.
    if re.search(r"\b(?:exclude|without|no|missing)\s+(?:(?:windows|sysmon|security)\s+)*(?:event|eid)\b", evidence):
        return {}
    ids = set(re.findall(r"\b(?:event(?:\s*id)?|eid)\s*[:#=]?\s*(\d{1,5})\b", evidence))
    if ids.intersection({"4698", "4702"}):
        ids.update(re.findall(r"\b(?:and|or)\s+(4698|4702)\b", evidence))

    def codes(name: str) -> tuple[int, ...]:
        return tuple(code for code in EVENTS[name].codes if str(code) in ids)

    # Only include locations actually named in the brief.
    downloads = bool(re.search(r"\bdownloads\b", evidence))
    temp = bool(re.search(r"\b(?:local|user)\s+temp(?:orary)?\b|appdata\\local\\temp", evidence))
    folder = (
        r"(Downloads|AppData\\Local\\Temp)" if downloads and temp else ("Downloads" if downloads else r"AppData\\Local\\Temp")
    )
    location = "Downloads or local Temp" if downloads and temp else ("Downloads" if downloads else "local Temp")
    exe = _PROFILE + folder + r'\\[^":]+\.exe'
    unquoted = r'[A-Za-z]:\\Users\\[^ \\":]+\\' + folder + r'\\[^ ":]+\.exe'
    found: dict[str, EventRule] = {}
    if (
        (selected := codes("process_access"))
        and (downloads or temp)
        and "sysmon" in evidence
        and re.search(r"\blsass\b", evidence)
    ):
        found["process_access"] = EventRule(
            selected,
            "LSASS access from a user folder executable",
            f"Review Sysmon process access with the read right from {location}. Access alone does not prove theft.",
            "Authorized diagnostic or support tools",
            {
                "SourceImage": exe,
                "TargetImage": r"[A-Za-z]:\\Windows\\System32\\lsass\.exe",
                "GrantedAccess": r"0x[0-9a-fA-F]{0,6}[13579bdfBDF][0-9a-fA-F]",
            },
        )

    if not re.search(r"\bsecurity\b", evidence):
        return found
    if (
        (selected := codes("windows_file_read"))
        and "chrome" in evidence
        and "login data" in evidence
        and re.search(r"\bread(?:s|ing)?\b", evidence)
    ):
        found["windows_file_read"] = EventRule(
            selected,
            "Chrome Login Data read outside standard browser paths",
            "Review Chrome Login Data reads outside expected Chrome paths in Default or numbered profiles. Compare the caller with approved backups, migration tools and scanners.",
            "Profile migration, backups or endpoint scanning",
            {
                "ObjectName": _PROFILE + r"AppData\\Local\\Google\\Chrome\\User Data\\(Default|Profile [0-9]+)\\Login Data",
                "AccessMask": r"0x[0-9a-fA-F]{0,7}[13579bdfBDF]",
                "ProcessName": r'[A-Za-z]:\\[^":]+\.exe',
            },
        )

    keys = set(re.findall(r"\brun(?:once)?\b", evidence))
    if (selected := codes("windows_registry_value")) and (downloads or temp) and "registry" in evidence and keys:
        key_pattern = "Run(Once)?" if len(keys) == 2 else ("RunOnce" if "runonce" in keys else "Run")
        key_description = "Run and RunOnce" if len(keys) == 2 else key_pattern
        found["windows_registry_value"] = EventRule(
            selected,
            "Logon value referencing a user folder executable",
            f"Inspect {key_description} values starting with an executable under {location}. Verify execution separately.",
            "Approved installer or logon agent",
            {"ObjectName": _RUN_KEY + key_pattern, "NewValue": f'("{exe}"|{unquoted})( .*)?'},
        )
    if (selected := codes("windows_task_change")) and (downloads or temp) and "task" in evidence and "command" in evidence:
        found["windows_task_change"] = EventRule(
            selected,
            "Scheduled task command in a user folder",
            f"Review task registration or update with an executable in {location}. Requires TaskExecCommand "
            "projected from Actions/Exec/Command in TaskContent (4698) or TaskContentNew (4702), one row per action.",
            "Approved updater or temporary management tool",
            {"TaskExecCommand": exe},
        )
    return found
