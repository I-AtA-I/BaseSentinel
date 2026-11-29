from types import SimpleNamespace

from basesentinel_agent import gui


def test_saved_collector_settings_round_trip(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "default_data_dir", lambda: tmp_path)

    gui._save_gui_settings(250, 120)

    assert gui._load_gui_settings() == ("250", "120")


def test_missing_or_invalid_saved_settings_fall_back_to_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "default_data_dir", lambda: tmp_path)
    assert gui._load_gui_settings() == ("500", "60")

    (tmp_path / "gui-settings.json").write_text("not json", encoding="utf-8")
    assert gui._load_gui_settings() == ("500", "60")

    (tmp_path / "gui-settings.json").write_text(
        '{"batch_size": 9999, "interval": 1}', encoding="utf-8"
    )
    assert gui._load_gui_settings() == ("500", "60")


def _window(monkeypatch, batch, interval, system_wide=True):
    app = gui.AgentWindow.__new__(gui.AgentWindow)
    app.system_wide_installed = system_wide
    app.batch_size = SimpleNamespace(get=lambda: batch)
    app.interval = SimpleNamespace(get=lambda: interval)
    app.pending_settings = None
    app.calls = []
    monkeypatch.setattr(app, "_append_activity", lambda *_a, **_k: None)
    monkeypatch.setattr(
        app,
        "_run_control",
        lambda action, arguments: app.calls.append((action, arguments)),
    )
    return app


def test_apply_settings_reinstalls_the_system_collector_with_new_values(monkeypatch):
    app = _window(monkeypatch, "250", "120")
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)

    app.apply_settings()

    assert app.calls == [(
        "install",
        ["startup-install", "--batch-size", "250", "--interval", "120"],
    )]
    assert app.pending_settings == (250, 120)


def test_apply_settings_rejects_an_interval_below_five_seconds(monkeypatch):
    app = _window(monkeypatch, "250", "1")
    errors = []
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *a, **_k: errors.append(a))
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)

    app.apply_settings()

    assert app.calls == []
    assert len(errors) == 1


def test_apply_settings_does_nothing_without_a_system_collector(monkeypatch):
    app = _window(monkeypatch, "250", "120", system_wide=False)
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)

    app.apply_settings()

    assert app.calls == []


def test_applied_settings_are_saved_only_after_a_successful_install(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "default_data_dir", lambda: tmp_path)
    app = _window(monkeypatch, "250", "120")
    app.pending_settings = (250, 120)

    app._commit_pending_settings()

    assert app.pending_settings is None
    assert gui._load_gui_settings() == ("250", "120")
