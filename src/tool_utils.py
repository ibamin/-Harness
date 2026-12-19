"""에이전트 도구 핸들러를 독립 유틸리티 함수로 추출.

기존 에이전트 클래스에 묶여 있던 시뮬레이션 로직을 분리하여,
Claude Code fork 환경에서도 직접 호출할 수 있게 합니다.

이 함수들은 LLM 호출 없이 동작하므로 API/구독 제약의 영향을 받지 않습니다.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

from .models.enums import RuleFormat

# ------------------------------------------------------------------ #
# ThreatAnalyst tools
# ------------------------------------------------------------------ #

EVENT_TYPES = ("process", "registry", "network", "file")

_ATTCK_KEYWORDS: list[tuple[tuple[str, ...], str, str]] = [
    (("powershell",), "T1059.001", "Command and Scripting Interpreter: PowerShell"),
    (("cmd.exe", "command shell"), "T1059.003",
     "Command and Scripting Interpreter: Windows Command Shell"),
    (("run key", "currentversion\\run", "autorun"),
     "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"),
    (("scheduled task", "schtasks"), "T1053.005", "Scheduled Task/Job: Scheduled Task"),
    (("inject", "hollow"), "T1055", "Process Injection"),
    (("beacon", "c2", "https", "http"), "T1071.001",
     "Application Layer Protocol: Web Protocols"),
    (("dns",), "T1071.004", "Application Layer Protocol: DNS"),
    (("encrypt",), "T1486", "Data Encrypted for Impact"),
    (("obfuscat", "encoded", "base64"), "T1027", "Obfuscated Files or Information"),
    (("registry",), "T1112", "Modify Registry"),
    (("drop", "temp", "download"), "T1105", "Ingress Tool Transfer"),
    (("discover", "systeminfo", "whoami"), "T1082", "System Information Discovery"),
]


def _seed(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16)


def sandbox_execute(sample_hash: str, timeout_sec: int = 300) -> dict[str, Any]:
    seed = _seed(sample_hash)
    execution_time = min(timeout_sec, 45 + seed % 120)
    return {
        "status": "executed",
        "sample_hash": sample_hash,
        "execution_time_sec": execution_time,
        "timeout_sec": timeout_sec,
        "snapshot_id": f"snap-{seed:08x}",
        "snapshot_reverted": True,
        "events_collected": True,
        "simulated": True,
    }


def collect_events(
    sample_hash: str,
    event_types: list[str] | None = None,
) -> dict[str, Any]:
    requested = [t for t in (event_types or EVENT_TYPES) if t in EVENT_TYPES] or list(
        EVENT_TYPES
    )
    seed = _seed(sample_hash)
    short = sample_hash[:8] or "sample"
    pid = 2000 + seed % 6000
    host = f"203.0.113.{1 + seed % 254}"

    catalog: dict[str, list[dict[str, Any]]] = {
        "process": [
            {"pid": pid, "name": f"{short}.exe", "parent": "explorer.exe",
             "cmdline": f"C:\\Users\\analyst\\Desktop\\{short}.exe"},
            {"pid": pid + 4, "name": "powershell.exe", "parent": f"{short}.exe",
             "cmdline": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <redacted>"},
        ],
        "registry": [
            {"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
             "action": "set_value",
             "value": f"C:\\Users\\analyst\\AppData\\Roaming\\{short}.exe"},
        ],
        "network": [
            {"dst": f"{host}:443", "protocol": "HTTPS",
             "bytes_sent": 512 + seed % 1024, "bytes_recv": 2048 + seed % 4096},
        ],
        "file": [
            {"path": f"C:\\Users\\analyst\\AppData\\Roaming\\{short}.exe", "action": "create"},
            {"path": f"C:\\Users\\analyst\\AppData\\Local\\Temp\\{short}.tmp", "action": "write"},
        ],
    }
    events = {etype: catalog[etype] for etype in requested}
    return {
        "sample_hash": sample_hash,
        "event_types": requested,
        "events": events,
        "event_count": sum(len(v) for v in events.values()),
        "simulated": True,
    }


def map_attck(behaviors: list[str]) -> dict[str, Any]:
    mappings: list[dict[str, Any]] = []
    for behavior in behaviors:
        lowered = str(behavior).lower()
        technique_id, technique_name, confidence = "", "", 0.0
        for keywords, tid, tname in _ATTCK_KEYWORDS:
            if any(k in lowered for k in keywords):
                technique_id, technique_name, confidence = tid, tname, 0.8
                break
        mappings.append({
            "behavior": behavior,
            "technique_id": technique_id or None,
            "technique_name": technique_name or "unmapped",
            "confidence": confidence,
        })
    return {"mappings": mappings, "simulated": True}


# ------------------------------------------------------------------ #
# PolicyExpert tools
# ------------------------------------------------------------------ #

def generate_sigma(
    title: str,
    logsource_product: str = "windows",
    logsource_service: str = "sysmon",
    detection_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fields = detection_fields or {}
    selection: list[str] = []
    if isinstance(fields, dict):
        for key, value in fields.items():
            if isinstance(value, (list, tuple)):
                selection.append(f"    {key}:")
                selection.extend(f"      - '{item}'" for item in value)
            else:
                selection.append(f"    {key}: '{value}'")
    if not selection:
        selection = ["    EventID: 1"]

    rule_body = (
        f"title: {title}\n"
        f"id: {uuid.uuid4()}\n"
        "status: experimental\n"
        f"description: Auto-generated Sigma rule for {title}\n"
        "logsource:\n"
        f"  product: {logsource_product}\n"
        f"  service: {logsource_service}\n"
        "detection:\n"
        "  selection:\n"
        f"{chr(10).join(selection)}\n"
        "  condition: selection\n"
        "falsepositives:\n"
        "  - Legitimate administrative activity\n"
        "level: medium\n"
    )
    syntax = validate_syntax(rule_body, RuleFormat.SIGMA)
    return {"rule_body": rule_body, "format": "sigma", "valid": syntax["valid"], "errors": syntax["errors"]}


def generate_eql(
    event_category: str = "process",
    conditions: dict[str, str] | list[str] | None = None,
) -> dict[str, Any]:
    clauses: list[str] = []
    if isinstance(conditions, dict):
        clauses = [f'{key} == "{value}"' for key, value in conditions.items()]
    elif isinstance(conditions, (list, tuple)):
        clauses = [str(c) for c in conditions if str(c).strip()]
    where = " and ".join(clauses) if clauses else "true"

    query = f"{event_category} where {where}"
    syntax = validate_syntax(query, RuleFormat.EQL)
    return {"query": query, "format": "eql", "valid": syntax["valid"], "errors": syntax["errors"]}


def generate_yara(
    rule_name: str,
    strings: dict[str, str] | list[str] | None = None,
    condition: str = "any of them",
) -> dict[str, Any]:
    string_lines: list[str] = []
    if isinstance(strings, dict):
        for name, value in strings.items():
            key = name if str(name).startswith("$") else f"${name}"
            string_lines.append(f'        {key} = "{value}"')
    elif isinstance(strings, (list, tuple)):
        for idx, value in enumerate(strings):
            string_lines.append(f'        $s{idx} = "{value}"')
    if not string_lines:
        string_lines = ['        $s0 = "placeholder"']

    rule_body = (
        f"rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        '        description = "Auto-generated YARA rule"\n'
        '        author = "mss-mdr-harness"\n'
        "    strings:\n"
        f"{chr(10).join(string_lines)}\n"
        "    condition:\n"
        f"        {condition}\n"
        "}\n"
    )
    syntax = validate_syntax(rule_body, RuleFormat.YARA)
    return {"rule_body": rule_body, "format": "yara", "valid": syntax["valid"], "errors": syntax["errors"]}


def validate_syntax(rule_body: str, fmt: RuleFormat | str) -> dict[str, Any]:
    fmt = RuleFormat(fmt)
    errors: list[str] = []
    body = rule_body.strip()
    if not body:
        errors.append("rule body is empty")
    elif fmt is RuleFormat.SIGMA:
        errors.extend(_check_sigma(body))
    elif fmt is RuleFormat.EQL:
        errors.extend(_check_eql(body))
    elif fmt is RuleFormat.YARA:
        errors.extend(_check_yara(body))
    return {"valid": not errors, "errors": errors}


def _check_sigma(body: str) -> list[str]:
    try:
        import yaml
    except ImportError:
        return [
            f"missing required key: {key}"
            for key in ("title", "logsource", "detection", "condition")
            if not re.search(rf"^\s*{key}\s*:", body, re.MULTILINE)
        ]
    try:
        doc = yaml.safe_load(body)
    except yaml.YAMLError as exc:
        return [f"invalid YAML: {exc}"]
    if not isinstance(doc, dict):
        return ["Sigma rule must be a YAML mapping"]
    errors = [f"missing required key: {key}" for key in ("title", "logsource", "detection") if key not in doc]
    detection = doc.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append("detection.condition is missing")
        if len(detection) < 2:
            errors.append("detection has no selection blocks")
    elif "detection" in doc:
        errors.append("detection must be a mapping")
    return errors


def _check_eql(body: str) -> list[str]:
    errors: list[str] = []
    for open_c, close_c in ("()", "[]"):
        if body.count(open_c) != body.count(close_c):
            errors.append(f"unbalanced '{open_c}{close_c}'")
    if body.count('"') % 2:
        errors.append("unbalanced double quotes")
    stripped = body.strip()
    if not stripped:
        errors.append("query is empty")
    elif not re.search(r"\bwhere\b", stripped):
        errors.append("EQL query must contain a 'where' clause")
    valid_categories = {"process", "file", "network", "registry", "dns", "library", "any"}
    first_word = stripped.split()[0].lower() if stripped.split() else ""
    if first_word == "sequence":
        if "[" not in stripped:
            errors.append("sequence query must contain event brackets []")
    elif first_word not in valid_categories:
        errors.append(
            f"EQL query should start with an event category "
            f"({', '.join(sorted(valid_categories))}) or 'sequence'"
        )
    return errors


def _check_yara(body: str) -> list[str]:
    errors: list[str] = []
    if not re.search(r"\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:\s*[\w\s]+)?\{", body):
        errors.append("missing 'rule <identifier> {' declaration")
    if not re.search(r"\bcondition\s*:", body):
        errors.append("missing 'condition:' section")
    if body.count("{") != body.count("}"):
        errors.append("unbalanced braces")
    defined = set(re.findall(r"(\$[A-Za-z0-9_]+)\s*=", body))
    cond = body.split("condition", 1)[-1] if "condition" in body else ""
    if defined and not re.search(r"\$|\bthem\b", cond):
        errors.append("strings are defined but never referenced in condition")
    return errors
