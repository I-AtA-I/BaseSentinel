from __future__ import annotations

import json
import os
import re
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


_EVENT_MAP = {
    4624: ("authentication", "login.success", 0),
    4625: ("authentication", "login.failed", 7),
    4672: ("authentication", "privilege.special_assignment", 5),
    4697: ("service", "service.installed", 7),
    4719: ("audit", "audit.policy_changed", 8),
    4720: ("account", "account.created", 7),
    4722: ("account", "account.enabled", 5),
    4723: ("account", "password.change_attempted", 4),
    4724: ("account", "password.reset", 6),
    4725: ("account", "account.disabled", 6),
    4726: ("account", "account.deleted", 7),
    4732: ("account", "group.member_added", 7),
    4733: ("account", "group.member_removed", 6),
    6416: ("system", "device.usb_storage_recognized", 5),
    1102: ("audit", "security_log.cleared", 9),
    4946: ("firewall", "firewall.rule_added", 6),
    4947: ("firewall", "firewall.rule_modified", 6),
    4948: ("firewall", "firewall.rule_deleted", 6),
    4950: ("firewall", "firewall.setting_changed", 8),
}
_ALLOWED_EVENT_FIELDS = {
    "TargetUserName", "SubjectUserName", "IpAddress", "WorkstationName",
    "LogonType", "ProcessName", "TargetDomainName", "SubjectDomainName",
    "Status", "SubStatus", "PrivilegeList",
    "TargetSid", "MemberName", "MemberSid", "TargetUserSid", "SubjectUserSid",
    "ServiceName", "ServiceFileName", "ServiceType", "StartType",
    "SubjectLogonId", "TargetLogonId", "DeviceId", "DeviceInstanceId",
    "DeviceDescription", "DeviceName", "ClassId", "ClassName",
    "VendorIds", "CompatibleIds", "LocationInformation", "LocationPaths",
    "ContainerId", "ManufacturerName",
    "ProfileChanged", "RuleId", "RuleName", "SettingType", "SettingValue",
    "Threat Name", "Path", "Process Name", "Detection Time", "Action Name",
    "Error Code", "Detection User", "Origin Name", "Source Name", "Type",
    "Pre Execution Status", "Post Clean Status", "Action Success",
    "Security intelligence Version", "Engine Version",
    "ID", "Threat ID", "Category", "Detection Origin", "Detection Type",
    "Detection Source", "User", "Action", "Action Status", "Error description",
}
_MAX_BATCH = 500

# Collect only events from the last day. A fresh installation (or an agent that was
# stopped for a long time) must not replay the whole log oldest-first: that delays
# every current event by hours, raises stale alerts and fills the dashboard with
# history that is outside its default 24-hour window.
_MAX_EVENT_AGE_HOURS = 24
_MAX_EVENT_AGE_MS = _MAX_EVENT_AGE_HOURS * 60 * 60 * 1000
# Event log reads go through PowerShell, which is slow on small virtual machines.
_POWERSHELL_TIMEOUT = 120
_PNP_AUDIT_SUBCATEGORY = "{0CCE9248-69AE-11D9-BED3-505054503030}"
_REQUIRED_AUDIT_POLICIES = (
    ("Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", True),
    ("Special Logon", "{0CCE921B-69AE-11D9-BED3-505054503030}", False),
    ("Security System Extension", "{0CCE9211-69AE-11D9-BED3-505054503030}", False),
    ("Audit Policy Change", "{0CCE922F-69AE-11D9-BED3-505054503030}", False),
    ("User Account Management", "{0CCE9235-69AE-11D9-BED3-505054503030}", True),
    ("Security Group Management", "{0CCE9237-69AE-11D9-BED3-505054503030}", True),
    ("Plug and Play Events", "{0CCE9248-69AE-11D9-BED3-505054503030}", False),
    ("Other System Events", "{0CCE9214-69AE-11D9-BED3-505054503030}", False),
    ("MPSSVC Rule-Level Policy Change", "{0CCE9232-69AE-11D9-BED3-505054503030}", False),
)


def _auditpol_success_enabled(output: str) -> bool:
    """Recognize an enabled Success audit setting in common Windows locales."""
    normalized = output.casefold()
    return any(
        marker in normalized
        for marker in ("success", "úspěch", "erfolg", "réussite", "éxito", "sucesso")
    )


def ensure_pnp_audit_activity() -> str:
    """Inspect Plug and Play auditing without requesting elevation or changing policy."""
    if os.name != "nt":
        return "unsupported"

    query = [
        "auditpol.exe",
        "/get",
        f"/subcategory:{_PNP_AUDIT_SUBCATEGORY}",
        "/r",
    ]
    try:
        current = subprocess.run(
            query,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not inspect Plug and Play audit policy: {exc}") from exc

    if current.returncode != 0:
        detail = current.stderr.strip()[:300]
        raise RuntimeError(
            "Could not inspect the Plug and Play audit policy."
            + (f" Details: {detail}" if detail else "")
        )
    if _auditpol_success_enabled(current.stdout):
        return "already-enabled"

    return "requires-admin"


def configure_required_audit_policy() -> list[str]:
    """Enable only audit subcategories needed by the Windows event collector.

    This function is called by the Administrator-approved system-wide installer.
    It intentionally does not enable process, object-access, or other high-volume
    auditing categories that the collector does not currently ingest.
    """
    if os.name != "nt":
        return []

    try:
        from basesentinel_windows.startup import windows_system_executable

        executable = windows_system_executable("auditpol.exe")
    except (OSError, RuntimeError, ValueError) as exc:
        return [f"auditpol: could not locate the Windows audit policy utility: {exc}"]

    warnings = []
    for name, subcategory, enable_failure in _REQUIRED_AUDIT_POLICIES:
        command = [
            executable,
            "/set",
            f"/subcategory:{subcategory}",
            "/success:enable",
        ]
        if enable_failure:
            command.append("/failure:enable")
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"{name}: {exc}")
            continue

        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[:300]
            warnings.append(
                f"{name}: {detail or f'auditpol exited with code {result.returncode}'}"
            )
    return warnings


# The only interpolated value is a validated integer Windows EventRecordID.
_POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$checkpoint = {record_id}

try {{
    $securityLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
    if (-not $securityLog.IsEnabled) {{
        throw 'The Windows Security event log is disabled.'
    }}

    $latestId = 0
    if ([long]$securityLog.RecordCount -gt 0) {{
        $latest = Get-WinEvent -LogName 'Security' -MaxEvents 1 -ErrorAction Stop
        if ($null -ne $latest) {{
            $latestId = [long]$latest.RecordId
        }}
    }}

    if ($checkpoint -gt $latestId) {{ $checkpoint = 0 }}
    $xpath = "*[System[(EventID=4624 or EventID=4625 or EventID=4672 or EventID=4697 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=6416 or EventID=1102 or EventID=4946 or EventID=4947 or EventID=4948 or EventID=4950) and (EventRecordID > $checkpoint) and TimeCreated[timediff(@SystemTime) <= {_max_age_ms}]]]"

    $events = @(Get-WinEvent -LogName 'Security' -FilterXPath $xpath -Oldest -MaxEvents {_max_batch} -ErrorAction SilentlyContinue | ForEach-Object {{
        [pscustomobject]@{{
            Id = $_.Id
            RecordId = $_.RecordId
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
            MachineName = $_.MachineName
            Message = $_.Message
            Xml = $_.ToXml()
        }}
    }})

    $payload = [pscustomobject]@{{
        LatestRecordId = $latestId
        Events = $events
    }}
    ConvertTo-Json -InputObject $payload -Depth 5 -Compress
}}
catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}}
"""


def _event_data(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    values = {}
    for item in root.findall(".//{*}EventData/{*}Data"):
        name = item.attrib.get("Name")
        if name in _ALLOWED_EVENT_FIELDS and len(values) < 32:
            values[name] = (item.text or "")[:512]
    return values


def _is_usb_storage_device(event_data: dict) -> bool:
    """Return True only for Plug and Play records identifying USB storage."""
    identifiers = " ".join(
        str(event_data.get(key) or "")
        for key in (
            "DeviceId",
            "DeviceInstanceId",
            "CompatibleIds",
            "ClassName",
            "DeviceDescription",
        )
    ).casefold()

    return (
        "usbstor\\" in identifiers
        or ("usb\\" in identifiers and "diskdrive" in identifiers)
    )


_USB_PERIPHERAL_CLASSES = {
    "mouse", "hidclass", "net", "image", "camera", "bluetooth",
    "ports", "modem", "smartcardreader", "wpd", "media", "printer",
}


def _normalize_device_id(value) -> str:
    """Casefold a device id and collapse repeated backslashes."""
    return re.sub(r"\\+", lambda _match: "\\", str(value or "").casefold())


def _usb_device_kind(event_data: dict) -> str | None:
    """Classify a Plug and Play record as storage, keyboard, peripheral or unrelated."""
    if _is_usb_storage_device(event_data):
        return "storage"

    identifiers = _normalize_device_id(
        " ".join(
            str(event_data.get(key) or "")
            for key in ("DeviceId", "DeviceInstanceId", "CompatibleIds")
        )
    )
    if "usb\\vid_" not in identifiers and "hid\\vid_" not in identifiers:
        return None

    class_name = str(event_data.get("ClassName") or "").casefold()
    if class_name == "keyboard":
        return "keyboard"
    if class_name in _USB_PERIPHERAL_CLASSES:
        return "peripheral"
    return None


# Win32_DiskDrive reports "Removable Media" for flash drives and "External hard disk
# media" for external disks. This text is never passed through str.format.
_USB_INVENTORY_POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
    $drives = @(Get-CimInstance -ClassName Win32_DiskDrive -Filter "InterfaceType='USB'" | ForEach-Object {
        [pscustomobject]@{
            PnpId = [string]$_.PNPDeviceID
            Media = [string]$_.MediaType
            Model = [string]$_.Model
            Size = [string]$_.Size
        }
    })
    ConvertTo-Json -InputObject $drives -Compress
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}
"""


def _usb_storage_inventory() -> list[dict]:
    """Return the connected USB disks, or an empty list when WMI cannot be queried."""
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _USB_INVENTORY_POWERSHELL,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0:
            return []
        parsed = json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def _device_serial(identifier: str) -> str:
    last_segment = _normalize_device_id(identifier).rsplit("\\", 1)[-1]
    return re.sub(r"&\d+$", "", last_segment)


def _usb_media_details(event_data: dict, inventory: list[dict]) -> dict:
    """Describe the media type of the USB disk behind a Plug and Play record.

    The classification is a heuristic: it depends on what the USB device reports to
    Windows and on the disk still being connected when the event is collected.
    """
    identifiers = [
        _normalize_device_id(event_data.get(key))
        for key in ("DeviceId", "DeviceInstanceId")
    ]
    for drive in inventory:
        pnp_id = _normalize_device_id(drive.get("PnpId"))
        if not pnp_id:
            continue
        for identifier in identifiers:
            if not identifier:
                continue
            serial = _device_serial(identifier)
            if identifier != pnp_id and not (len(serial) >= 6 and serial in pnp_id):
                continue

            media = str(drive.get("Media") or "").casefold()
            if media == "removable media":
                kind = "flash_drive"
            elif media == "external hard disk media":
                kind = "external_disk"
            else:
                kind = "unknown"
            details = {"MediaKind": kind}
            model = str(drive.get("Model") or "").strip()[:128]
            if model:
                details["StorageModel"] = model
            try:
                size_gb = round(int(str(drive.get("Size") or "0")) / 1_000_000_000)
            except ValueError:
                size_gb = 0
            if size_gb > 0:
                details["StorageSizeGB"] = str(size_gb)
            return details
    return {"MediaKind": "unknown"}


def collect_security_events(last_record_id: int = 0) -> tuple[list[dict], int]:
    """Read the next ordered batch of allowlisted Security events."""
    if type(last_record_id) is not int or last_record_id < 0:
        raise ValueError("Invalid Windows event record checkpoint.")

    script = _POWERSHELL.format(
        record_id=last_record_id,
        _max_batch=_MAX_BATCH,
        _max_age_ms=_MAX_EVENT_AGE_MS,
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_POWERSHELL_TIMEOUT,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Reading the Windows Security event log timed out."
        ) from exc
    except OSError as exc:
        raise RuntimeError(
            "Could not start PowerShell to read the Windows Security event log."
        ) from exc

    if result.returncode != 0:
        detail = result.stderr.strip()[:300]
        message = (
            "Could not read the Windows Security event log. "
            "Run the agent with an account that has permission to read "
            "the Security log (for example, an administrator or an account "
            "granted the required Event Log Readers access)."
        )
        raise RuntimeError(
            message + (f" Details: {detail}" if detail else "")
        )

    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Windows event log returned invalid data.") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("Events"), list):
        raise RuntimeError("Windows event log returned an unexpected response.")

    try:
        latest_record_id = max(0, int(raw.get("LatestRecordId") or 0))
    except (TypeError, ValueError):
        raise RuntimeError(
            "Windows event log returned an invalid checkpoint."
        ) from None

    events = []
    record_ids = []
    usb_inventory: list[dict] | None = None
    for item in raw["Events"]:
        if not isinstance(item, dict) or item.get("Id") not in _EVENT_MAP:
            continue
        category, event_type, severity = _EVENT_MAP[item["Id"]]
        record_id = item.get("RecordId")
        computer = str(item.get("MachineName") or "windows-host")
        if record_id is None:
            continue
        try:
            record_id = int(record_id)
            occurred_at = datetime.fromisoformat(
                item["TimeCreated"].replace("Z", "+00:00")
            )
            event_data = _event_data(item["Xml"])
        except (KeyError, ValueError, ET.ParseError, TypeError):
            continue
        record_ids.append(record_id)
        if item["Id"] == 6416:
            device_kind = _usb_device_kind(event_data)
            if device_kind is None:
                # Keep the checkpoint moving, but do not report unrelated devices.
                continue
            if device_kind == "keyboard":
                event_type, severity = "device.usb_keyboard_recognized", 7
            elif device_kind == "peripheral":
                event_type, severity = "device.usb_peripheral_recognized", 2
            else:
                if usb_inventory is None:
                    usb_inventory = _usb_storage_inventory()
                event_data.update(_usb_media_details(event_data, usb_inventory))
        event_data.update({"record_id": record_id, "computer": computer})
        message = str(
            item.get("Message") or f"Windows Security event {item['Id']}"
        )[:4096].strip()
        if not message:
            message = f"Windows Security event {item['Id']}"
        events.append({
            "event_uid": str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"windows-security:{computer}:{record_id}:{item['Id']}:{item['TimeCreated']}",
            )),
            "schema_version": 1,
            "category": category,
            "event_type": event_type,
            "severity": severity,
            "source": "Windows Security",
            "event_code": str(item["Id"]),
            "message": message,
            "event_data": event_data,
            "occurred_at": occurred_at.astimezone(timezone.utc).isoformat().replace(
                "+00:00",
                "Z",
            ),
        })

    if len(raw["Events"]) >= _MAX_BATCH and record_ids:
        next_checkpoint = max(record_ids)
    else:
        # A short page means all matching events up to the current log tail were read.
        next_checkpoint = latest_record_id
    return events, next_checkpoint



_DEFENDER_EVENT_MAP = {
    1116: ("application", "malware.detected", 10),
    1117: ("application", "malware.remediation_completed", 3),
    1118: ("application", "malware.remediation_failed", 10),
    1121: ("application", "attack_surface_reduction.blocked", 8),
    5001: ("application", "defender.realtime_protection_disabled", 9),
}


_DEFENDER_POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$checkpoint = {record_id}
$channel = 'Microsoft-Windows-Windows Defender/Operational'
try {{
    $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
    if (-not $log.IsEnabled) {{
        throw 'The Microsoft Defender Operational event log is disabled.'
    }}
    $latestId = 0
    if ([long]$log.RecordCount -gt 0) {{
        $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop
        if ($null -ne $latest) {{ $latestId = [long]$latest.RecordId }}
    }}
    if ($checkpoint -gt $latestId) {{ $checkpoint = 0 }}
    $xpath = "*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1121 or EventID=5001) and (EventRecordID > $checkpoint) and TimeCreated[timediff(@SystemTime) <= {_max_age_ms}]]]"
    $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -Oldest -MaxEvents {_max_batch} -ErrorAction SilentlyContinue | ForEach-Object {{
        [pscustomobject]@{{
            Id = $_.Id
            RecordId = $_.RecordId
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
            MachineName = $_.MachineName
            Message = $_.Message
            Xml = $_.ToXml()
        }}
    }})
    [pscustomobject]@{{ LatestRecordId = $latestId; Events = $events }} |
        ConvertTo-Json -Depth 5 -Compress
}}
catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}}
"""


def collect_defender_events(last_record_id: int = 0) -> tuple[list[dict], int]:
    """Read malware and Attack Surface Reduction events from Defender Operational."""
    if type(last_record_id) is not int or last_record_id < 0:
        raise ValueError("Invalid Windows Defender event record checkpoint.")

    script = _DEFENDER_POWERSHELL.format(
        record_id=last_record_id,
        _max_batch=_MAX_BATCH,
        _max_age_ms=_MAX_EVENT_AGE_MS,
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_POWERSHELL_TIMEOUT,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Reading the Windows Defender event log timed out.") from exc
    except OSError as exc:
        raise RuntimeError("Could not start PowerShell to read the Windows Defender event log.") from exc

    if result.returncode != 0:
        detail = result.stderr.strip()[:300]
        raise RuntimeError(
            "Could not read the Windows Defender Operational event log."
            + (f" Details: {detail}" if detail else "")
        )

    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Windows Defender event log returned invalid data.") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("Events"), list):
        raise RuntimeError("Windows Defender event log returned an unexpected response.")

    try:
        latest_record_id = max(0, int(raw.get("LatestRecordId") or 0))
    except (TypeError, ValueError):
        raise RuntimeError("Windows Defender event log returned an invalid checkpoint.") from None

    events = []
    record_ids = []
    for item in raw["Events"]:
        if not isinstance(item, dict) or item.get("Id") not in _DEFENDER_EVENT_MAP:
            continue
        category, event_type, severity = _DEFENDER_EVENT_MAP[item["Id"]]
        record_id = item.get("RecordId")
        computer = str(item.get("MachineName") or "windows-host")
        if record_id is None:
            continue
        try:
            record_id = int(record_id)
            occurred_at = datetime.fromisoformat(item["TimeCreated"].replace("Z", "+00:00"))
            event_data = _event_data(item["Xml"])
        except (KeyError, ValueError, ET.ParseError, TypeError):
            continue
        record_ids.append(record_id)
        event_data.update({"record_id": record_id, "computer": computer})
        message = str(item.get("Message") or f"Microsoft Defender event {item['Id']}")[:4096].strip()
        if not message:
            message = f"Microsoft Defender event {item['Id']}"
        events.append({
            "event_uid": str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"windows-defender:{computer}:{record_id}:{item['Id']}:{item['TimeCreated']}",
            )),
            "schema_version": 1,
            "category": category,
            "event_type": event_type,
            "severity": severity,
            "source": "Microsoft Defender",
            "event_code": str(item["Id"]),
            "message": message,
            "event_data": event_data,
            "occurred_at": occurred_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        })

    if len(raw["Events"]) >= _MAX_BATCH and record_ids:
        next_checkpoint = max(record_ids)
    else:
        next_checkpoint = latest_record_id
    return events, next_checkpoint
