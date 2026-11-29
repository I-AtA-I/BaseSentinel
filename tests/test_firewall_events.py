from basesentinel.services.detection import DetectionService
from basesentinel_agent import windows_eventlog


def test_firewall_events_are_collected_and_alerted():
    expected = {
        4946: "firewall.rule_added",
        4947: "firewall.rule_modified",
        4948: "firewall.rule_deleted",
        4950: "firewall.setting_changed",
    }
    for code, event_type in expected.items():
        category, mapped_type, _ = windows_eventlog._EVENT_MAP[code]
        assert category == "firewall"
        assert mapped_type == event_type
        assert f"EventID={code}" in windows_eventlog._POWERSHELL
        assert event_type in DetectionService.IMPORTANT_EVENT_RULES


def test_mpssvc_audit_policy_is_enabled_by_the_installer():
    subcategories = {item[1] for item in windows_eventlog._REQUIRED_AUDIT_POLICIES}
    assert "{0CCE9232-69AE-11D9-BED3-505054503030}" in subcategories
