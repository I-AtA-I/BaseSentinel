from __future__ import annotations

import sys

import pytest

from basesentinel import create_app, db, server, server_setup
from basesentinel_windows import startup


class _SqliteConfig:
    TESTING = True
    SECRET_KEY = "test-secret"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_TRACK_MODIFICATIONS = False


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("BASESENTINEL_SERVER_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def sqlite_app():
    app = create_app(_SqliteConfig)
    with app.app_context():
        db.create_all()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


class FakePrompter:
    def __init__(self, answers=(), confirms=()):
        self.answers = list(answers)
        self.confirms = list(confirms)
        self.said = []

    def say(self, message=""):
        self.said.append(message)

    def ask(self, prompt, default=None, *, secret=False, allow_empty=False):
        answer = self.answers.pop(0)
        if answer == "":
            return default if default is not None else ""
        return answer

    def confirm(self, prompt, default=True):
        return self.confirms.pop(0)


@pytest.fixture
def wizard(monkeypatch):
    """Replace every side effect of run_setup and record the calls."""
    calls = []
    monkeypatch.setattr(server_setup, "_require_admin", lambda: None)
    monkeypatch.setattr(
        server_setup, "check_database_connection", lambda settings: calls.append(("db", dict(settings)))
    )
    monkeypatch.setattr(server_setup, "build_app", lambda settings=None: "app")
    monkeypatch.setattr(server_setup, "run_migrations", lambda app: calls.append(("migrate",)))
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: False)
    monkeypatch.setattr(
        server_setup, "create_admin_user", lambda app, user, password: calls.append(("admin", user, password))
    )
    monkeypatch.setattr(server_setup, "install_service", lambda: calls.append(("service",)))
    monkeypatch.setattr(server_setup, "set_firewall_rule", lambda port: calls.append(("firewall", port)))
    return calls


# --------------------------------------------------------------------------- #
# .env handling
# --------------------------------------------------------------------------- #

def test_env_round_trip_keeps_awkward_passwords(home):
    password = 'p@ss "w#rd\\ $x ${y} \u00e9'
    values = {"DB_PASSWORD": password, "SECRET_KEY": "abc"}

    path = server_setup.write_env(values)

    assert server_setup.read_env(path) == values


def test_env_values_with_line_breaks_are_rejected(home):
    with pytest.raises(server_setup.SetupError):
        server_setup.write_env({"DB_PASSWORD": "a\nb"})


def test_load_environment_reads_server_home_without_overriding(home, monkeypatch):
    (home / ".env").write_text('DB_USER="from-file"\nDB_NAME="fromfile"\n', encoding="utf-8")
    monkeypatch.setenv("DB_USER", "from-machine")
    monkeypatch.delenv("DB_NAME", raising=False)

    server_setup.load_environment()

    import os

    assert os.environ["DB_USER"] == "from-machine"
    assert os.environ["DB_NAME"] == "fromfile"
    monkeypatch.delenv("DB_NAME", raising=False)


def test_from_source_there_is_no_server_home(monkeypatch):
    monkeypatch.delenv("BASESENTINEL_SERVER_HOME", raising=False)

    assert server_setup.server_home() is None
    assert server_setup.log_directory() is None


def test_installed_server_logs_go_to_the_server_home(home):
    assert server._log_path() == home / "Logs" / "server.log"


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #

def test_missing_database_gets_a_helpful_message(monkeypatch):
    import pymysql

    def fail(**kwargs):
        raise pymysql.err.OperationalError(1049, "Unknown database")

    monkeypatch.setattr(pymysql, "connect", fail)

    with pytest.raises(server_setup.SetupError, match="CREATE DATABASE"):
        server_setup.check_database_connection({"DB_NAME": "bs", "DB_USER": "u"})


def test_wrong_password_gets_a_helpful_message(monkeypatch):
    import pymysql

    def fail(**kwargs):
        raise pymysql.err.OperationalError(1045, "Access denied")

    monkeypatch.setattr(pymysql, "connect", fail)

    with pytest.raises(server_setup.SetupError, match="user name or password"):
        server_setup.check_database_connection({"DB_NAME": "bs", "DB_USER": "u"})


def test_build_app_uses_explicit_settings():
    settings = {
        "SECRET_KEY": "s",
        "PAIRING_CODE_PEPPER": "p",
        "DB_HOST": "db.example",
        "DB_PORT": "3306",
        "DB_NAME": "bs",
        "DB_USER": "user",
        "DB_PASSWORD": "p@ss/w:rd",
    }

    app = server_setup.build_app(settings)

    url = app.config["SQLALCHEMY_DATABASE_URI"]
    assert (url.host, url.port, url.database, url.username) == ("db.example", 3306, "bs", "user")
    assert url.password == "p@ss/w:rd"


def test_migrations_ship_with_the_repository():
    assert (server_setup.migrations_directory() / "alembic.ini").is_file()


def test_create_admin_user_and_detect_it(sqlite_app):
    assert server_setup.active_admin_exists(sqlite_app) is False

    server_setup.create_admin_user(sqlite_app, "Boss", "a-long-enough-password")

    assert server_setup.active_admin_exists(sqlite_app) is True
    with pytest.raises(server_setup.SetupError, match="already taken"):
        server_setup.create_admin_user(sqlite_app, "boss", "another-long-password")


def test_create_admin_user_rejects_short_passwords(sqlite_app):
    with pytest.raises(server_setup.SetupError, match="12 characters"):
        server_setup.create_admin_user(sqlite_app, "boss", "short")


def test_missing_schema_is_reported_clearly():
    app = create_app(_SqliteConfig)  # no tables created

    with pytest.raises(server_setup.SetupError, match="migrations"):
        server_setup.active_admin_exists(app)


# --------------------------------------------------------------------------- #
# The setup wizard
# --------------------------------------------------------------------------- #

def test_fresh_setup_runs_every_step_in_order(home, wizard):
    prompter = FakePrompter(
        answers=[
            "db.local", "3306", "bs", "bsuser", "dbpass",  # database
            "0.0.0.0", "5055",                              # listen address / port
            "admin", "a-long-enough-password", "a-long-enough-password",
        ],
        confirms=[True, True],  # apply migrations, open the firewall
    )

    server_setup.run_setup(prompter)

    assert [call[0] for call in wizard] == ["db", "migrate", "admin", "firewall", "service"]
    assert wizard[3] == ("firewall", 5055)
    saved = server_setup.read_env(home / ".env")
    assert saved["DB_HOST"] == "db.local"
    assert saved["DB_PASSWORD"] == "dbpass"
    assert saved["BASESENTINEL_SERVER_PORT"] == "5055"
    assert len(saved["SECRET_KEY"]) == 64 and len(saved["PAIRING_CODE_PEPPER"]) == 64
    assert saved["SECRET_KEY"] != saved["PAIRING_CODE_PEPPER"]


def test_loopback_setup_does_not_touch_the_firewall(home, wizard):
    prompter = FakePrompter(
        answers=["127.0.0.1", "3305", "bs", "u", "pw", "", "", "admin", "a-long-enough-password", "a-long-enough-password"],
        confirms=[True],
    )

    server_setup.run_setup(prompter)

    assert "firewall" not in [call[0] for call in wizard]


def test_rerun_keeps_secrets_and_skips_the_admin_prompt(home, wizard, monkeypatch):
    server_setup.write_env(
        {
            "SECRET_KEY": "keep-secret",
            "PAIRING_CODE_PEPPER": "keep-pepper",
            "DB_HOST": "h",
            "DB_PORT": "3305",
            "DB_NAME": "bs",
            "DB_USER": "u",
            "DB_PASSWORD": "pw",
        }
    )
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: True)
    prompter = FakePrompter(confirms=[True, False])  # keep configuration, skip migrations

    server_setup.run_setup(prompter)

    assert [call[0] for call in wizard] == ["db", "service"]
    saved = server_setup.read_env(home / ".env")
    assert saved["SECRET_KEY"] == "keep-secret"
    assert saved["PAIRING_CODE_PEPPER"] == "keep-pepper"


def test_changing_settings_still_keeps_existing_secrets(home, wizard, monkeypatch):
    server_setup.write_env(
        {
            "SECRET_KEY": "keep-secret",
            "PAIRING_CODE_PEPPER": "keep-pepper",
            "DB_HOST": "old",
            "DB_PORT": "3305",
            "DB_NAME": "bs",
            "DB_USER": "u",
            "DB_PASSWORD": "pw",
        }
    )
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: True)
    prompter = FakePrompter(
        answers=["new-host", "", "", "", "", "", ""],  # blank answers keep the defaults
        confirms=[False, False],                       # do not keep configuration, skip migrations
    )

    server_setup.run_setup(prompter)

    saved = server_setup.read_env(home / ".env")
    assert saved["DB_HOST"] == "new-host"
    assert saved["DB_PASSWORD"] == "pw"  # an empty answer keeps the current password
    assert saved["SECRET_KEY"] == "keep-secret"


def test_database_failure_lets_the_operator_try_again(home, wizard, monkeypatch):
    attempts = []

    def flaky(settings):
        attempts.append(settings["DB_HOST"])
        if len(attempts) == 1:
            raise server_setup.SetupError("rejected")

    monkeypatch.setattr(server_setup, "check_database_connection", flaky)
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: True)
    prompter = FakePrompter(
        answers=["bad", "3305", "bs", "u", "pw", "", "", "good", "", "", "", "", "", ""],
        confirms=[True, False],  # enter settings again, skip migrations
    )

    server_setup.run_setup(prompter)

    assert attempts == ["bad", "good"]


def test_database_failure_without_retry_stops_before_writing(home, wizard, monkeypatch):
    def reject(settings):
        raise server_setup.SetupError("rejected")

    monkeypatch.setattr(server_setup, "check_database_connection", reject)
    prompter = FakePrompter(
        answers=["h", "3305", "bs", "u", "pw", "", ""],
        confirms=[False],
    )

    with pytest.raises(server_setup.SetupError, match="rejected"):
        server_setup.run_setup(prompter)

    assert not (home / ".env").exists()


def test_admin_password_mismatch_asks_again(home, wizard):
    prompter = FakePrompter(
        answers=[
            "h", "3305", "bs", "u", "pw", "", "",
            "admin", "a-long-enough-password", "different-password-here",
            "admin", "a-long-enough-password", "a-long-enough-password",
        ],
        confirms=[True],
    )

    server_setup.run_setup(prompter)

    admins = [call for call in wizard if call[0] == "admin"]
    assert len(admins) == 1


# --------------------------------------------------------------------------- #
# Start at boot
# --------------------------------------------------------------------------- #

@pytest.fixture
def task_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(server_setup, "_require_admin", lambda: None)
    monkeypatch.setattr(startup, "task_exists", lambda name: True)
    monkeypatch.setattr(startup, "is_task_running", lambda name: True)
    monkeypatch.setattr(startup, "end_task", lambda name: calls.append(("end", name)) or True)
    monkeypatch.setattr(
        startup,
        "register_system_boot_task",
        lambda name, command, **kwargs: calls.append(("register", name, list(command), kwargs)),
    )
    monkeypatch.setattr(startup, "allow_users_to_read_task", lambda name: calls.append(("readable", name)))
    monkeypatch.setattr(startup, "run_task", lambda name: calls.append(("run", name)))
    monkeypatch.setattr(startup, "remove_task", lambda name: calls.append(("remove", name)) or True)
    return calls


def test_installed_server_is_registered_as_a_boot_task(home, monkeypatch, task_calls):
    monkeypatch.setattr(server_setup, "is_frozen", lambda: True)
    monkeypatch.setattr(sys, "executable", r"C:\Program Files\BaseSentinel Server\BaseSentinelServer.exe")

    server_setup.install_service()

    assert [call[0] for call in task_calls] == ["end", "register", "readable", "run"]
    register = task_calls[1]
    assert register[1] == "BaseSentinel Server"
    assert register[2] == [r"C:\Program Files\BaseSentinel Server\BaseSentinelServer.exe", "run"]
    assert register[3]["working_directory"] == home


def test_source_checkout_runs_the_module(home, task_calls):
    server_setup.install_service()

    assert task_calls[1][2] == [sys.executable, "-m", "basesentinel.server", "run"]


def test_remove_service_stops_and_removes_the_task(home, task_calls, monkeypatch):
    monkeypatch.setattr(server_setup, "remove_firewall_rule", lambda: task_calls.append(("firewall-removed",)))

    assert server_setup.remove_service() is True

    assert [call[0] for call in task_calls] == ["end", "remove", "firewall-removed"]


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #

def test_server_parser_has_the_setup_commands():
    parser = server.build_parser()

    assert parser.parse_args(["setup"]).handler is server.setup_server
    assert parser.parse_args(["check-db"]).handler is server.check_database
    assert parser.parse_args(["migrate"]).handler is server.migrate_database
    assert parser.parse_args(["create-admin"]).handler is server.create_admin
    assert parser.parse_args(["service-remove"]).handler is server.remove_service


def test_setup_errors_become_a_clean_message(monkeypatch, capsys):
    def fail(prompter=None):
        raise server_setup.SetupError("nope")

    monkeypatch.setattr(server_setup, "run_setup", fail)

    assert server.setup_server(None) == 1
    assert "Error: nope" in capsys.readouterr().out


def test_migrate_requires_configuration(monkeypatch, capsys):
    for key in server_setup.REQUIRED_KEYS:
        monkeypatch.delenv(key, raising=False)

    assert server.migrate_database(None) == 1
    assert "setup" in capsys.readouterr().out
