from __future__ import annotations

import json
import subprocess

import pytest

from basesentinel_agent import windows_eventlog


def _capture_script(monkeypatch, collector, checkpoint=0):
    captured = {}

    def fake_run(args, **kwargs):
        captured["script"] = args[-1]
        return subprocess.CompletedProcess(args, 0, json.dumps({"LatestRecordId": 0, "Events": []}), "")

    monkeypatch.setattr(windows_eventlog.subprocess, "run", fake_run)
    collector(checkpoint)
    return captured["script"]


COLLECTORS = [
    pytest.param(windows_eventlog.collect_security_events, id="security"),
    pytest.param(windows_eventlog.collect_defender_events, id="defender"),
]


def test_events_are_limited_to_the_last_day():
    assert windows_eventlog._MAX_EVENT_AGE_MS == 24 * 60 * 60 * 1000


@pytest.mark.parametrize("collector", COLLECTORS)
def test_a_first_run_does_not_replay_the_whole_log(monkeypatch, collector):
    script = _capture_script(monkeypatch, collector, checkpoint=0)

    assert "TimeCreated[timediff(@SystemTime) <= 86400000]" in script
    assert "EventRecordID > $checkpoint" in script


@pytest.mark.parametrize("collector", COLLECTORS)
def test_the_age_filter_also_applies_after_a_long_pause(monkeypatch, collector):
    # An agent that was stopped for days resumes from today, not from its old checkpoint.
    script = _capture_script(monkeypatch, collector, checkpoint=12345)

    assert "$checkpoint = 12345" in script
    assert "TimeCreated[timediff(@SystemTime) <= 86400000]" in script


@pytest.mark.parametrize("collector", COLLECTORS)
def test_the_xpath_brackets_are_balanced(monkeypatch, collector):
    script = _capture_script(monkeypatch, collector)
    xpath = next(line for line in script.splitlines() if line.strip().startswith("$xpath ="))

    assert xpath.count("[") == xpath.count("]")
    assert xpath.count("(") == xpath.count(")")


@pytest.mark.parametrize("collector", COLLECTORS)
def test_event_text_is_emitted_as_utf8(monkeypatch, collector):
    """Czech Windows messages were garbled because the Security script printed in the OEM code page."""
    script = _capture_script(monkeypatch, collector)

    assert "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)" in script
    assert "$OutputEncoding = [Console]::OutputEncoding" in script


def test_czech_event_text_survives_decoding(monkeypatch):
    message = "Účet byl úspěšně přihlášen. Předmět: ID zabezpečení"
    xml = '<Event><EventData><Data Name="TargetUserName">uživatel</Data></EventData></Event>'
    payload = {
        "LatestRecordId": 5,
        "Events": [{
            "Id": 4624,
            "RecordId": 5,
            "TimeCreated": "2026-11-29T11:03:00.0000000Z",
            "MachineName": "DESKTOP",
            "Message": message,
            "Xml": xml,
        }],
    }
    monkeypatch.setattr(
        windows_eventlog.subprocess,
        "run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, json.dumps(payload, ensure_ascii=False), ""),
    )

    events, _ = windows_eventlog.collect_security_events(0)

    assert message[:20] in events[0]["message"]
    assert "\ufffd" not in events[0]["message"]
