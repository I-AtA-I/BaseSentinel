import uuid

import pytest

from basesentinel import create_app, db
from basesentinel.models import Agent, Alert, Asset
from basesentinel.services import DetectionService, EventIngestionService


class TestConfig:
    TESTING = True
    SECRET_KEY = "test-secret"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_TRACK_MODIFICATIONS = False


@pytest.fixture
def app():
    app = create_app(TestConfig)

    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def agent(app):
    asset = Asset(
        display_name="Detection Test",
        hostname="detection-test",
        asset_type="workstation",
    )
    agent = Agent(
        asset=asset,
        platform="windows",
        platform_version="11",
        architecture="x64",
        agent_version="0.1.0",
        status="active",
    )
    db.session.add_all([asset, agent])
    db.session.commit()
    return agent.id


def ingest(
    agent_id,
    event_type,
    category,
    severity,
    event_data,
    minute=0,
):
    payload = {
        "event_uid": str(uuid.uuid4()),
        "schema_version": 1,
        "category": category,
        "event_type": event_type,
        "severity": severity,
        "source": "Detection Test",
        "message": "Detection test event",
        "event_data": event_data,
        "occurred_at": f"2026-11-29T15:{minute:02d}:00Z",
    }
    return EventIngestionService.ingest(agent_id, payload).event


def failed_login(agent_id, event_data, minute=0):
    return ingest(agent_id, "login.failed", "authentication", 7, event_data, minute)


def test_windows_failed_logons_use_target_user_name(app, agent):
    for minute in range(5):
        failed_login(agent, {"TargetUserName": "alice"}, minute)

    alerts = Alert.query.filter_by(rule_key="repeated_failed_logins").all()

    assert len(alerts) == 1
    assert alerts[0].occurrence_count == 5


def test_failed_logons_without_a_real_account_name_are_ignored(app, agent):
    for minute in range(5):
        failed_login(agent, {"TargetUserName": "-"}, minute)

    assert Alert.query.count() == 0


def test_many_failures_from_one_source_create_a_spraying_alert(app, agent):
    for index in range(10):
        failed_login(
            agent,
            {"TargetUserName": f"user{index}", "IpAddress": "203.0.113.7"},
            minute=index % 5,
        )

    assert Alert.query.filter_by(rule_key="repeated_failed_logins").count() == 0
    alert = Alert.query.filter_by(
        rule_key=DetectionService.FAILED_LOGIN_SOURCE_RULE
    ).one()
    assert alert.occurrence_count == 10
    assert alert.severity == 8
    assert "203.0.113.7" in alert.description


def test_failures_from_loopback_addresses_do_not_create_source_alerts(app, agent):
    for index in range(10):
        failed_login(
            agent,
            {"TargetUserName": f"user{index}", "IpAddress": "127.0.0.1"},
            minute=index % 5,
        )

    assert Alert.query.filter_by(
        rule_key=DetectionService.FAILED_LOGIN_SOURCE_RULE
    ).count() == 0


@pytest.mark.parametrize(
    ("kind", "title"),
    [
        ("flash_drive", "USB flash drive connected"),
        ("external_disk", "External USB disk connected"),
        ("unknown", "USB storage device recognized"),
    ],
)
def test_usb_storage_alert_title_reflects_the_media_kind(app, agent, kind, title):
    ingest(
        agent,
        "device.usb_storage_recognized",
        "system",
        5,
        {
            "DeviceId": "USBSTOR\\Disk\\DEVICE_A",
            "MediaKind": kind,
            "StorageModel": "Kingston DataTraveler",
            "StorageSizeGB": "32",
        },
    )

    alert = Alert.query.filter_by(
        rule_key=DetectionService.IMPORTANT_EVENT_RULE
    ).one()

    assert alert.title == title
    if kind != "unknown":
        assert "Kingston DataTraveler" in alert.description
        assert "32 GB" in alert.description


def test_new_usb_keyboard_creates_one_alert_per_device(app, agent):
    for minute in range(2):
        ingest(
            agent,
            "device.usb_keyboard_recognized",
            "system",
            7,
            {"DeviceId": "HID\\VID_046D&PID_C31C\\7&1A2B3C&0&0000"},
            minute,
        )

    alerts = Alert.query.filter_by(
        rule_key=DetectionService.IMPORTANT_EVENT_RULE
    ).all()

    assert len(alerts) == 1
    assert alerts[0].title == "USB keyboard or HID device connected"


def test_usb_peripheral_events_are_recorded_without_alerts(app, agent):
    ingest(
        agent,
        "device.usb_peripheral_recognized",
        "system",
        2,
        {"DeviceId": "USB\\VID_046D&PID_C077\\5&1A2B3C&0&1", "ClassName": "Mouse"},
    )

    assert Alert.query.count() == 0


def test_defender_realtime_protection_disabled_creates_an_alert(app, agent):
    ingest(
        agent,
        "defender.realtime_protection_disabled",
        "application",
        9,
        {},
    )

    alert = Alert.query.filter_by(
        rule_key=DetectionService.IMPORTANT_EVENT_RULE
    ).one()

    assert alert.title == "Microsoft Defender real-time protection disabled"
    assert alert.severity == 9
