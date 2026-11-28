from __future__ import annotations

import json
import subprocess

import pytest

from basesentinel import server, server_install, server_setup
from basesentinel.server_setup import SetupError


def _done(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


@pytest.fixture
def home(monkeypatch, tmp_path):
    server_home = tmp_path / "Server"
    monkeypatch.setenv("BASESENTINEL_SERVER_HOME", str(server_home))
    return server_home


class Messages(list):
    """Collects what the installer logs."""

    def log(self, message):
        self.append(message)


@pytest.fixture
def messages():
    return Messages()


# --------------------------------------------------------------------------- #
# Answers from the installer
# --------------------------------------------------------------------------- #

def test_no_answers_file_means_empty_answers():
    answers = server_install.load_answers(None)

    assert (answers.admin_username, answers.listen_host, answers.listen_port) == ("", "", 0)


def test_answers_are_normalised(tmp_path):
    path = tmp_path / "answers.json"
    path.write_text(
        json.dumps(
            {
                "admin_username": " Boss ",
                "admin_password": "a-long-enough-password",
                "listen_host": "0.0.0.0",
                "listen_port": 5055,
                "open_firewall": True,
            }
        ),
        encoding="utf-8",
    )

    answers = server_install.load_answers(path)

    assert answers.admin_username == "boss"
    assert answers.listen_port == 5055 and answers.open_firewall is True


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"listen_port": 70000}, "port"),
        ({"admin_username": "Bad Name!", "admin_password": "a-long-enough-password"}, "user name"),
        ({"admin_username": "boss", "admin_password": "short"}, "12 characters"),
    ],
)
def test_invalid_answers_are_rejected(tmp_path, payload, message):
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(SetupError, match=message):
        server_install.load_answers(path)


def test_unreadable_answers_are_reported(tmp_path):
    with pytest.raises(SetupError, match="answers"):
        server_install.load_answers(tmp_path / "missing.json")


# --------------------------------------------------------------------------- #
# Services and ports
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "output, code, expected",
    [
        ("SERVICE_NAME: X\n        STATE              : 4  RUNNING\n", 0, 4),
        ("SERVICE_NAME: X\n        STATE              : 1  ZASTAVENO\n", 0, 1),  # localised wording
        ("", 1060, None),
    ],
)
def test_service_state_is_read_from_the_numeric_code(monkeypatch, output, code, expected):
    monkeypatch.setattr(server_install, "_sc", lambda *args, **kwargs: _done(output, code))

    assert server_install.service_state("BaseSentinelDB") == expected


def test_unexpected_service_query_output_is_an_error(monkeypatch):
    monkeypatch.setattr(server_install, "_sc", lambda *args, **kwargs: _done("???", 5))

    with pytest.raises(SetupError):
        server_install.service_state("BaseSentinelDB")


def test_database_port_skips_ports_that_are_taken(monkeypatch):
    taken = {3305, 3306}
    monkeypatch.setattr(server_install, "port_in_use", lambda port, host="127.0.0.1": port in taken)

    assert server_install.choose_database_port() == 3307


def test_database_port_search_gives_up(monkeypatch):
    monkeypatch.setattr(server_install, "port_in_use", lambda port, host="127.0.0.1": True)

    with pytest.raises(SetupError, match="free database port"):
        server_install.choose_database_port()


def test_database_ini_listens_on_localhost_only(home):
    text = server_install.render_database_ini(3310)

    assert "bind-address=127.0.0.1" in text
    assert text.count("port=3310") == 2
    assert "\\" not in text.split("datadir=")[1].splitlines()[0]  # forward slashes only


def test_configured_port_is_read_back_from_the_ini(home):
    server_install.database_home().mkdir(parents=True)
    server_install.database_ini().write_text(server_install.render_database_ini(3312), encoding="utf-8")

    assert server_install.configured_database_port() == 3312


# --------------------------------------------------------------------------- #
# Creating the database objects
# --------------------------------------------------------------------------- #

class FakeCursor:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, statement, params=None):
        self.connection.statements.append((statement, params))
        self._row = (server_install.DB_NAME,) if statement.startswith("SHOW DATABASES") and self.connection.exists else None

    def fetchone(self):
        return self._row


class FakeConnection:
    def __init__(self, exists):
        self.exists = exists
        self.statements = []
        self.closed = False

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        pass

    def close(self):
        self.closed = True


@pytest.mark.parametrize("exists", [False, True])
def test_database_is_created_only_when_missing(monkeypatch, messages, exists):
    import pymysql

    connection = FakeConnection(exists)
    monkeypatch.setattr(pymysql, "connect", lambda **kwargs: connection)

    result = server_install.ensure_database_objects(
        messages.log, port=3305, root_password="root", app_password="app-pw"
    )

    statements = [statement for statement, _ in connection.statements]
    assert result is exists
    assert any(s.startswith("CREATE DATABASE") for s in statements) is (not exists)
    assert sum(s.startswith("CREATE USER IF NOT EXISTS") for s in statements) == 2  # localhost + 127.0.0.1
    assert sum(s.startswith("GRANT ALL PRIVILEGES") for s in statements) == 2
    assert ("ALTER USER 'basesentinel'@'127.0.0.1' IDENTIFIED BY %s", ("app-pw",)) in connection.statements
    assert connection.closed
    assert any("already exists" in line for line in messages) is exists


def test_root_login_failure_is_reported(monkeypatch, messages):
    import pymysql

    def refuse(**kwargs):
        raise pymysql.err.OperationalError(1045, "Access denied")

    monkeypatch.setattr(pymysql, "connect", refuse)

    with pytest.raises(SetupError, match="sign in"):
        server_install.ensure_database_objects(messages.log, port=1, root_password="x", app_password="y")


# --------------------------------------------------------------------------- #
# Deciding what to do about the database
# --------------------------------------------------------------------------- #

@pytest.fixture
def database(monkeypatch, home):
    """Fake every side effect of ensure_database and record what happens."""
    state = {
        "service": None,          # None = not installed, 4 = running, 1 = stopped
        "managed": False,
        "connect_ok": True,
        "calls": [],
        "port_free": 3305,
    }

    monkeypatch.setattr(server_install, "service_state", lambda name: state["service"])
    monkeypatch.setattr(server_install, "managed_instance_present", lambda: state["managed"])
    monkeypatch.setattr(server_install, "configured_database_port", lambda default=3305: 3307)
    monkeypatch.setattr(server_install, "choose_database_port", lambda preferred=3305: state["port_free"])
    monkeypatch.setattr(
        server_install, "start_database_service", lambda log, **kw: state["calls"].append("start")
    )

    def install(log, port):
        state["calls"].append(("install", port))
        return "root-pw"

    monkeypatch.setattr(server_install, "install_managed_instance", install)

    def objects(log, **kwargs):
        state["calls"].append(("objects", kwargs["port"], kwargs["root_password"], kwargs["app_password"]))
        return False

    monkeypatch.setattr(server_install, "ensure_database_objects", objects)

    def check(settings):
        state["calls"].append(("check", settings["DB_PORT"]))
        if not state["connect_ok"]:
            raise SetupError("rejected")

    monkeypatch.setattr(server_setup, "check_database_connection", check)
    return state


EXISTING = {
    "DB_HOST": "127.0.0.1",
    "DB_PORT": "3305",
    "DB_NAME": "basesentinel",
    "DB_USER": "basesentinel",
    "DB_PASSWORD": "saved-pw",
}


def test_working_existing_database_is_reused_and_nothing_is_created(database, messages):
    result = server_install.ensure_database(dict(EXISTING), messages.log)

    assert result == EXISTING
    assert database["calls"] == [("check", "3305")]
    assert any("nothing to create" in line for line in messages)


def test_stopped_database_service_is_started_before_checking(database, messages):
    database["service"] = 1

    server_install.ensure_database(dict(EXISTING), messages.log)

    assert database["calls"][0] == "start"


def test_unreachable_external_database_is_never_replaced(database, messages):
    database["connect_ok"] = False

    with pytest.raises(SetupError, match="cannot be reached"):
        server_install.ensure_database(dict(EXISTING), messages.log)

    assert [call for call in database["calls"] if call[0] in ("install", "objects")] == []


def test_lost_login_of_our_own_database_is_repaired_with_the_same_password(database, messages, home):
    database["connect_ok"] = False
    database["managed"] = True
    database["service"] = 4
    server_install.database_home().mkdir(parents=True)
    server_install.root_secret_file().write_text("root-from-file\n", encoding="utf-8")

    result = server_install.ensure_database(dict(EXISTING), messages.log)

    assert ("objects", 3307, "root-from-file", "saved-pw") in database["calls"]
    assert result["DB_PASSWORD"] == "saved-pw" and result["DB_PORT"] == "3307"


def test_existing_instance_without_configuration_is_reused(database, messages, home):
    database["managed"] = True
    database["service"] = 4
    server_install.database_home().mkdir(parents=True)
    server_install.root_secret_file().write_text("root-from-file", encoding="utf-8")

    result = server_install.ensure_database({}, messages.log)

    assert not any(call[0] == "install" for call in database["calls"] if isinstance(call, tuple))
    assert result["DB_USER"] == "basesentinel" and len(result["DB_PASSWORD"]) == 48
    assert any("already installed" in line for line in messages)


def test_leftover_data_without_a_service_registers_the_service_again(database, messages):
    database["managed"] = True
    database["service"] = None

    server_install.ensure_database({}, messages.log)

    assert ("install", 3307) in database["calls"]  # the port saved in my.ini


def test_missing_root_password_file_is_explained(database, messages):
    database["managed"] = True
    database["service"] = 4

    with pytest.raises(SetupError, match="password file"):
        server_install.ensure_database({}, messages.log)


def test_clean_computer_gets_a_new_database_instance(database, messages):
    result = server_install.ensure_database({}, messages.log)

    assert database["calls"][0] == ("install", 3305)
    assert database["calls"][1][0] == "objects"
    assert result["DB_HOST"] == "127.0.0.1" and result["DB_PORT"] == "3305"
    assert result["DB_NAME"] == "basesentinel" and len(result["DB_PASSWORD"]) == 48


def test_busy_default_port_moves_the_new_instance(database, messages):
    database["port_free"] = 3311

    result = server_install.ensure_database({}, messages.log)

    assert ("install", 3311) in database["calls"]
    assert result["DB_PORT"] == "3311"
    assert any("in use" in line for line in messages)


# --------------------------------------------------------------------------- #
# Installing the MariaDB service
# --------------------------------------------------------------------------- #

@pytest.fixture
def bundled_mariadb(monkeypatch, tmp_path):
    bin_dir = tmp_path / "mariadb" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "mariadbd.exe").write_bytes(b"")
    (bin_dir / "mariadb-install-db.exe").write_bytes(b"")
    monkeypatch.setenv("BASESENTINEL_MARIADB_DIR", str(tmp_path / "mariadb"))
    return bin_dir


def test_new_instance_is_initialised_registered_and_started(monkeypatch, home, bundled_mariadb, messages):
    commands = []
    states = iter([None])  # not installed before registration

    def run(arguments, **kwargs):
        commands.append(arguments)
        if "mariadb-install-db.exe" in arguments[0]:
            (server_install.database_data_dir() / "mysql").mkdir(parents=True)
        return _done()

    monkeypatch.setattr(server_install, "_run", run)
    monkeypatch.setattr(server_install, "service_state", lambda name: next(states, 4))
    started = []
    monkeypatch.setattr(server_install, "start_database_service", lambda log, **kw: started.append(True))

    root_password = server_install.install_managed_instance(messages.log, 3306)

    initialiser, daemon = commands
    assert f"--datadir={server_install.database_data_dir()}" in initialiser
    assert f"--password={root_password}" in initialiser
    assert daemon[1:3] == ["--install", "BaseSentinelDB"]
    assert daemon[3] == f"--defaults-file={server_install.database_ini()}"
    assert server_install.root_secret_file().read_text(encoding="utf-8") == root_password
    assert "port=3306" in server_install.database_ini().read_text(encoding="utf-8")
    assert started == [True]


def test_existing_data_is_never_reinitialised(monkeypatch, home, bundled_mariadb, messages):
    (server_install.database_data_dir() / "mysql").mkdir(parents=True)
    server_install.root_secret_file().write_text("kept-root-password", encoding="utf-8")
    commands = []
    monkeypatch.setattr(server_install, "_run", lambda arguments, **kw: commands.append(arguments) or _done())
    monkeypatch.setattr(server_install, "service_state", lambda name: 4)
    monkeypatch.setattr(server_install, "start_database_service", lambda log, **kw: None)

    password = server_install.install_managed_instance(messages.log, 3305)

    assert password == "kept-root-password"
    assert commands == []  # service already registered, data already initialised


def test_failed_initialisation_is_reported(monkeypatch, home, bundled_mariadb, messages):
    monkeypatch.setattr(server_install, "_run", lambda arguments, **kw: _done("boom", 1))
    monkeypatch.setattr(server_install, "service_state", lambda name: None)

    with pytest.raises(SetupError, match="Initialising the database failed"):
        server_install.install_managed_instance(messages.log, 3305)


def test_incomplete_bundle_is_reported(monkeypatch, home, tmp_path, messages):
    monkeypatch.setenv("BASESENTINEL_MARIADB_DIR", str(tmp_path / "nothing"))

    with pytest.raises(SetupError, match="incomplete"):
        server_install.install_managed_instance(messages.log, 3305)


# --------------------------------------------------------------------------- #
# Whole installation
# --------------------------------------------------------------------------- #

@pytest.fixture
def steps(monkeypatch, home):
    calls = []
    monkeypatch.setattr(server_setup, "_require_admin", lambda: None)
    monkeypatch.setattr(
        server_install,
        "ensure_database",
        lambda existing, log: {**EXISTING, **{k: v for k, v in existing.items() if k.startswith("DB_")}},
    )
    monkeypatch.setattr(server_setup, "build_app", lambda settings=None: "app")
    monkeypatch.setattr(server_setup, "run_migrations", lambda app: calls.append("migrate"))
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: False)
    monkeypatch.setattr(
        server_setup, "create_admin_user", lambda app, user, pw: calls.append(("admin", user, pw))
    )
    monkeypatch.setattr(server_setup, "set_firewall_rule", lambda port: calls.append(("firewall", port)))
    monkeypatch.setattr(server_setup, "install_service", lambda: calls.append("service"))
    monkeypatch.setattr(
        server_install, "wait_for_server", lambda host, port, **kw: calls.append(("wait", host, port))
    )
    return calls


def test_fresh_installation_runs_every_step(steps, home, messages):
    answers = server_install.Answers(
        admin_username="boss",
        admin_password="a-long-enough-password",
        listen_host="0.0.0.0",
        listen_port=5055,
        open_firewall=True,
    )

    server_install.provision(answers, messages.log)

    assert steps == [
        "migrate",
        ("admin", "boss", "a-long-enough-password"),
        ("firewall", 5055),
        "service",
        ("wait", "0.0.0.0", 5055),
    ]
    saved = server_setup.read_env(home / ".env")
    assert saved["BASESENTINEL_SERVER_PORT"] == "5055" and saved["DB_PORT"] == "3305"
    assert len(saved["SECRET_KEY"]) == 64


def test_firewall_is_left_alone_unless_asked_for(steps, home, messages):
    answers = server_install.Answers(
        admin_username="boss", admin_password="a-long-enough-password", listen_host="0.0.0.0", listen_port=5055
    )

    server_install.provision(answers, messages.log)

    assert not any(isinstance(call, tuple) and call[0] == "firewall" for call in steps)


def test_upgrade_keeps_secrets_extra_settings_and_the_admin(steps, home, monkeypatch, messages):
    server_setup.write_env(
        {
            **EXISTING,
            "SECRET_KEY": "keep-secret",
            "PAIRING_CODE_PEPPER": "keep-pepper",
            "BASESENTINEL_SERVER_HOST": "127.0.0.1",
            "BASESENTINEL_SERVER_PORT": "5100",
            "MY_EXTRA": "kept",
        }
    )
    monkeypatch.setattr(server_setup, "active_admin_exists", lambda app: True)

    server_install.provision(server_install.Answers(), messages.log)  # the installer asks nothing on upgrade

    saved = server_setup.read_env(home / ".env")
    assert saved["SECRET_KEY"] == "keep-secret" and saved["PAIRING_CODE_PEPPER"] == "keep-pepper"
    assert saved["BASESENTINEL_SERVER_PORT"] == "5100" and saved["MY_EXTRA"] == "kept"
    assert steps == ["migrate", "service", ("wait", "127.0.0.1", 5100)]


def test_missing_administrator_is_an_error(steps, home, messages):
    with pytest.raises(SetupError, match="administrator"):
        server_install.provision(server_install.Answers(), messages.log)


def test_run_install_writes_a_log_and_returns_the_outcome(steps, home):
    assert server_install.run_install(None) == 1  # no administrator was provided
    log = (home / "Logs" / "setup.log").read_text(encoding="utf-8")
    assert "ERROR" in log and "installation started" in log


def test_unexpected_errors_are_logged_with_a_traceback(monkeypatch, home):
    def explode(answers, log):
        raise ValueError("surprise")

    monkeypatch.setattr(server_install, "provision", explode)

    assert server_install.run_install(None) == 2
    assert "surprise" in (home / "Logs" / "setup.log").read_text(encoding="utf-8")


def test_wait_for_server_gives_up_with_a_pointer_to_the_log(monkeypatch, home):
    def refuse(url, timeout):
        raise OSError("refused")

    monkeypatch.setattr(server_install.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(server_install.time, "sleep", lambda seconds: None)

    with pytest.raises(SetupError, match="did not answer"):
        server_install.wait_for_server("127.0.0.1", 5000, timeout=0.01)


# --------------------------------------------------------------------------- #
# Uninstall and command line
# --------------------------------------------------------------------------- #

def test_uninstall_removes_both_services_but_keeps_the_data(monkeypatch, home):
    calls = []
    monkeypatch.setattr(server_setup, "remove_service", lambda: calls.append("server-task") or True)
    monkeypatch.setattr(server_install, "remove_database_service", lambda log: calls.append("db-service") or True)
    data = server_install.database_data_dir()
    data.mkdir(parents=True)

    assert server_install.run_uninstall() == 0

    assert calls == ["server-task", "db-service"]
    assert data.is_dir()


def test_a_failing_server_task_never_leaves_the_database_service_behind(monkeypatch, home):
    calls = []

    def broken():
        raise RuntimeError("schtasks failed")  # not a SetupError

    monkeypatch.setattr(server_setup, "remove_service", broken)
    monkeypatch.setattr(server_install, "remove_database_service", lambda log: calls.append("db-service") or True)

    assert server_install.run_uninstall() == 1

    assert calls == ["db-service"]
    log = (home / "Logs" / "uninstall.log").read_text(encoding="utf-8")
    assert "schtasks failed" in log and "finished with errors" in log


def test_database_service_is_stopped_before_it_is_deleted(monkeypatch):
    sc_calls = []
    states = iter([4, 4, 1])  # running, still running while stopping, then stopped

    monkeypatch.setattr(server_install, "service_state", lambda name: next(states, 1))
    monkeypatch.setattr(
        server_install, "_sc", lambda *args, **kwargs: sc_calls.append(args[0]) or _done()
    )
    monkeypatch.setattr(server_install.time, "sleep", lambda seconds: None)

    assert server_install.remove_database_service(lambda message: None) is True
    assert sc_calls == ["stop", "delete"]


def test_install_and_uninstall_commands_exist(tmp_path):
    parser = server.build_parser()

    install = parser.parse_args(["install", "--answers-file", str(tmp_path / "a.json")])

    assert install.handler is server.install_server
    assert install.answers_file == tmp_path / "a.json"
    assert parser.parse_args(["install"]).answers_file is None
    assert parser.parse_args(["uninstall"]).handler is server.uninstall_server
