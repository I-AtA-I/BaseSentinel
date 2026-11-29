import json
import subprocess

from basesentinel_agent import windows_eventlog

KEYBOARD_XML = (
    "<Event><EventData>"
    '<Data Name="DeviceId">HID\\VID_046D&amp;PID_C31C\\7&amp;1A2B3C&amp;0&amp;0000</Data>'
    '<Data Name="ClassName">Keyboard</Data>'
    "</EventData></Event>"
)
STORAGE_XML = (
    "<Event><EventData>"
    '<Data Name="DeviceId">USB\\VID_0951&amp;PID_1666\\1831BFBD3065C57029600109</Data>'
    '<Data Name="ClassName">DiskDrive</Data>'
    '<Data Name="DeviceDescription">USB Mass Storage Device</Data>'
    "</EventData></Event>"
)
USBSTOR_ID = (
    "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER&REV_1.00\\1831BFBD3065C57029600109&0"
)


def _security_output(xml, record_id=700, latest=700):
    return {
        "LatestRecordId": latest,
        "Events": [{
            "Id": 6416,
            "RecordId": record_id,
            "TimeCreated": "2026-11-29T10:00:00Z",
            "MachineName": "WORKSTATION",
            "Message": "A new external device was recognized by the system.",
            "Xml": xml,
        }],
    }


def _patch_run(monkeypatch, security_output, inventory=None, inventory_error=None):
    def fake_run(args, **kwargs):
        if "Win32_DiskDrive" in args[-1]:
            if inventory_error is not None:
                raise inventory_error
            return subprocess.CompletedProcess(args, 0, json.dumps(inventory or []), "")
        return subprocess.CompletedProcess(args, 0, json.dumps(security_output), "")

    monkeypatch.setattr(windows_eventlog.subprocess, "run", fake_run)


def test_usb_keyboard_is_reported_with_its_own_event_type(monkeypatch):
    _patch_run(monkeypatch, _security_output(KEYBOARD_XML))

    events, checkpoint = windows_eventlog.collect_security_events()

    assert checkpoint == 700
    assert len(events) == 1
    assert events[0]["event_type"] == "device.usb_keyboard_recognized"
    assert events[0]["severity"] == 7
    assert events[0]["category"] == "system"


def test_internal_pnp_devices_are_ignored_but_advance_the_checkpoint(monkeypatch):
    xml = (
        "<Event><EventData>"
        '<Data Name="DeviceId">ACPI\\PNP0303\\4&amp;1F3B2A9&amp;0</Data>'
        '<Data Name="ClassName">Keyboard</Data>'
        "</EventData></Event>"
    )
    _patch_run(monkeypatch, _security_output(xml))

    events, checkpoint = windows_eventlog.collect_security_events()

    assert events == []
    assert checkpoint == 700


def test_usb_hubs_are_ignored(monkeypatch):
    xml = (
        "<Event><EventData>"
        '<Data Name="DeviceId">USB\\ROOT_HUB30\\4&amp;1F3B2A9&amp;0&amp;0</Data>'
        '<Data Name="ClassName">USB</Data>'
        "</EventData></Event>"
    )
    _patch_run(monkeypatch, _security_output(xml))

    events, _checkpoint = windows_eventlog.collect_security_events()

    assert events == []


def test_removable_media_is_classified_as_a_flash_drive(monkeypatch):
    inventory = [{
        "PnpId": USBSTOR_ID,
        "Media": "Removable Media",
        "Model": "Kingston DataTraveler",
        "Size": "32000000000",
    }]
    _patch_run(monkeypatch, _security_output(STORAGE_XML), inventory)

    events, _checkpoint = windows_eventlog.collect_security_events()

    assert len(events) == 1
    data = events[0]["event_data"]
    assert events[0]["event_type"] == "device.usb_storage_recognized"
    assert data["MediaKind"] == "flash_drive"
    assert data["StorageModel"] == "Kingston DataTraveler"
    assert data["StorageSizeGB"] == "32"


def test_external_hard_disk_media_is_classified_as_an_external_disk(monkeypatch):
    inventory = [{
        "PnpId": USBSTOR_ID,
        "Media": "External hard disk media",
        "Model": "WD Elements",
        "Size": "1000000000000",
    }]
    _patch_run(monkeypatch, _security_output(STORAGE_XML), inventory)

    events, _checkpoint = windows_eventlog.collect_security_events()

    assert events[0]["event_data"]["MediaKind"] == "external_disk"


def test_unavailable_wmi_inventory_leaves_the_media_kind_unknown(monkeypatch):
    _patch_run(
        monkeypatch,
        _security_output(STORAGE_XML),
        inventory_error=subprocess.TimeoutExpired("powershell.exe", 30),
    )

    events, _checkpoint = windows_eventlog.collect_security_events()

    assert len(events) == 1
    assert events[0]["event_data"]["MediaKind"] == "unknown"


def test_defender_realtime_protection_disabled_is_collected(monkeypatch):
    output = {
        "LatestRecordId": 910,
        "Events": [{
            "Id": 5001,
            "RecordId": 910,
            "TimeCreated": "2026-11-29T09:00:00Z",
            "MachineName": "WORKSTATION",
            "Message": "Real-time protection is disabled.",
            "Xml": "<Event><EventData></EventData></Event>",
        }],
    }
    captured = {}

    def fake_run(args, **kwargs):
        captured["script"] = args[-1]
        return subprocess.CompletedProcess(args, 0, json.dumps(output), "")

    monkeypatch.setattr(windows_eventlog.subprocess, "run", fake_run)
    events, checkpoint = windows_eventlog.collect_defender_events(900)

    assert "EventID=5001" in captured["script"]
    assert checkpoint == 910
    assert len(events) == 1
    assert events[0]["event_type"] == "defender.realtime_protection_disabled"
    assert events[0]["severity"] == 9
    assert events[0]["category"] == "application"
