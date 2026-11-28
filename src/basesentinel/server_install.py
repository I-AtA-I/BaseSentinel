"""Unattended installation of the BaseSentinel server (run by the installer).

The installer copies the program and a bundled MariaDB, then runs
``BaseSentinelServer.exe install``. This module does the rest without asking
anything on a console:

1. **Database.** If this computer already has the BaseSentinel database (a
   working configuration, or the MariaDB instance this installer created
   earlier), it is reused and nothing is created. Otherwise a dedicated MariaDB
   instance (Windows service ``BaseSentinelDB``, localhost only, its own port)
   is installed, and the ``basesentinel`` database and user are created.
2. Configuration (``.env``) with generated secret keys.
3. Database migrations and the first administrator.
4. Windows Firewall rule (when the web interface listens on the network).
5. The server as a SYSTEM task that starts at boot, started now.

Every step is safe to repeat, so the same installer also upgrades.
Console output and the log are plain ASCII (legacy Windows code pages).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import traceback
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from basesentinel import server_setup
from basesentinel.server_setup import SetupError

DB_SERVICE = "BaseSentinelDB"
DB_NAME = "basesentinel"
DB_USER = "basesentinel"
DEFAULT_DB_PORT = 3305
DB_PORT_SEARCH_RANGE = 95

SERVICE_STOPPED = 1
SERVICE_RUNNING = 4
SERVICE_NOT_INSTALLED = 1060  # sc.exe exit code

USERNAME_PATTERN = re.compile(r"[a-z0-9._-]{3,64}")


# --------------------------------------------------------------------------- #
# Log
# --------------------------------------------------------------------------- #

class SetupLog:
    """Write progress to Logs\\setup.log and to the console."""

    def __init__(self, path: Path | None = None):
        self.path = path

    def __call__(self, message: str) -> None:
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {message}"
        try:
            print(line)
        except (UnicodeEncodeError, OSError):
            pass
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(line + "\n")
            except OSError:
                pass


# --------------------------------------------------------------------------- #
# Answers from the installer
# --------------------------------------------------------------------------- #

@dataclass
class Answers:
    admin_username: str = ""
    admin_password: str = ""
    listen_host: str = ""
    listen_port: int = 0
    open_firewall: bool = False


def load_answers(path: Path | None) -> Answers:
    if path is None:
        return Answers()
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SetupError(f"Could not read the installer answers: {exc}") from exc

    answers = Answers(
        admin_username=str(data.get("admin_username", "")).strip().lower(),
        admin_password=str(data.get("admin_password", "")),
        listen_host=str(data.get("listen_host", "")).strip(),
        listen_port=int(data.get("listen_port", 0) or 0),
        open_firewall=bool(data.get("open_firewall", False)),
    )
    if answers.listen_port and not 1 <= answers.listen_port <= 65535:
        raise SetupError("The web interface port must be between 1 and 65535.")
    if answers.admin_username and not USERNAME_PATTERN.fullmatch(answers.admin_username):
        raise SetupError(
            "The administrator user name must use 3-64 characters: a-z, 0-9, dot, dash, underscore."
        )
    if answers.admin_username and len(answers.admin_password) < 12:
        raise SetupError("The administrator password must contain at least 12 characters.")
    return answers


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

def database_home() -> Path:
    home = server_setup.server_home()
    if home is None:
        raise SetupError(
            "Installation is available for the installed server. "
            "Set BASESENTINEL_SERVER_HOME to use it from source."
        )
    return home.parent / "Database"


def database_data_dir() -> Path:
    return database_home() / "data"


def database_ini() -> Path:
    return database_home() / "my.ini"


def root_secret_file() -> Path:
    return database_home() / "root.secret"


def mariadb_directory() -> Path:
    override = os.environ.get("BASESENTINEL_MARIADB_DIR")
    if override:
        return Path(override)
    return Path(sys.executable).resolve().parent / "mariadb"


def _initialised(data_dir: Path) -> bool:
    return (data_dir / "mysql").is_dir()


# --------------------------------------------------------------------------- #
# Windows services (sc.exe)
# --------------------------------------------------------------------------- #

def _run(arguments: list[str], *, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    from basesentinel_windows.startup import _hidden_subprocess_kwargs

    try:
        return subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=timeout,
            **_hidden_subprocess_kwargs(),
        )
    except subprocess.TimeoutExpired as exc:
        raise SetupError(f"{Path(arguments[0]).name} did not finish in {int(timeout)} seconds.") from exc
    except OSError as exc:
        raise SetupError(f"Could not run {arguments[0]}: {exc}") from exc


def _sc(*arguments: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    from basesentinel_windows.startup import windows_system_executable

    return _run([windows_system_executable("sc.exe"), *arguments], timeout=timeout)


def service_state(name: str) -> int | None:
    """Return the service state code (4 = running, 1 = stopped), or None if not installed."""
    result = _sc("query", name)
    if result.returncode == SERVICE_NOT_INSTALLED:
        return None
    match = re.search(r"STATE\s*:\s*(\d+)", result.stdout)
    if result.returncode != 0 or not match:
        raise SetupError(f"Could not query the {name} service: {(result.stdout or result.stderr).strip()[-200:]}")
    return int(match.group(1))


def _wait_for_state(name: str, wanted: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if service_state(name) == wanted:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


def _database_error_tail() -> str:
    try:
        logs = sorted(database_data_dir().glob("*.err"), key=lambda path: path.stat().st_mtime)
        if logs:
            lines = logs[-1].read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
            return " Last lines of the database log: " + " | ".join(lines)
    except OSError:
        pass
    return ""


def start_database_service(log, *, timeout: float = 90) -> None:
    state = service_state(DB_SERVICE)
    if state is None:
        raise SetupError(f"The {DB_SERVICE} service is not installed.")
    if state == SERVICE_RUNNING:
        return
    log(f"Starting the {DB_SERVICE} service...")
    result = _sc("start", DB_SERVICE)
    if result.returncode not in (0, 1056):  # 1056: already running
        raise SetupError(
            f"Could not start the {DB_SERVICE} service: {(result.stdout or result.stderr).strip()[-200:]}"
            + _database_error_tail()
        )
    if not _wait_for_state(DB_SERVICE, SERVICE_RUNNING, timeout):
        raise SetupError(f"The {DB_SERVICE} service did not start." + _database_error_tail())


def stop_database_service(log, *, timeout: float = 60) -> None:
    state = service_state(DB_SERVICE)
    if state in (None, SERVICE_STOPPED):
        return
    log(f"Stopping the {DB_SERVICE} service...")
    _sc("stop", DB_SERVICE)
    if not _wait_for_state(DB_SERVICE, SERVICE_STOPPED, timeout):
        raise SetupError(f"The {DB_SERVICE} service did not stop.")


def remove_database_service(log) -> bool:
    if service_state(DB_SERVICE) is None:
        return False
    stop_database_service(log)
    result = _sc("delete", DB_SERVICE)
    if result.returncode != 0:
        raise SetupError(f"Could not remove the {DB_SERVICE} service: {(result.stdout or result.stderr).strip()[-200:]}")
    return True


# --------------------------------------------------------------------------- #
# Ports
# --------------------------------------------------------------------------- #

def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        if probe.connect_ex((host, port)) == 0:
            return True
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as binder:
        try:
            binder.bind((host, port))
        except OSError:
            return True
    return False


def choose_database_port(preferred: int = DEFAULT_DB_PORT) -> int:
    for port in range(preferred, preferred + DB_PORT_SEARCH_RANGE):
        if not port_in_use(port):
            return port
    raise SetupError(f"No free database port was found between {preferred} and {preferred + DB_PORT_SEARCH_RANGE - 1}.")


def configured_database_port(default: int = DEFAULT_DB_PORT) -> int:
    try:
        match = re.search(r"(?m)^\s*port\s*=\s*(\d+)", database_ini().read_text(encoding="utf-8"))
    except OSError:
        return default
    return int(match.group(1)) if match else default


# --------------------------------------------------------------------------- #
# The managed MariaDB instance
# --------------------------------------------------------------------------- #

def render_database_ini(port: int) -> str:
    data_dir = str(database_data_dir()).replace("\\", "/")
    return (
        "# BaseSentinel database. Managed by the BaseSentinel server installer.\n"
        "[mysqld]\n"
        f"datadir={data_dir}\n"
        f"port={port}\n"
        "bind-address=127.0.0.1\n"
        "character-set-server=utf8mb4\n"
        "collation-server=utf8mb4_general_ci\n"
        "\n"
        "[client]\n"
        f"port={port}\n"
    )


def install_managed_instance(log, port: int) -> str:
    """Create the data directory, register and start the MariaDB service.

    Returns the root password. A fresh random one is generated and kept in a file
    that only Administrators and SYSTEM can read, so setup can repair the
    application's database user later.
    """
    bin_dir = mariadb_directory() / "bin"
    daemon = bin_dir / "mariadbd.exe"
    initialiser = bin_dir / "mariadb-install-db.exe"
    for tool in (daemon, initialiser):
        if not tool.is_file():
            raise SetupError(f"The bundled database is incomplete: {tool} was not found.")

    home = database_home()
    home.mkdir(parents=True, exist_ok=True)
    server_setup.restrict_to_administrators(home)

    secret_path = root_secret_file()
    if _initialised(database_data_dir()):
        log("A BaseSentinel database folder already exists; keeping its data.")
        if not secret_path.is_file():
            raise SetupError(
                f"The database folder {database_data_dir()} already holds data, but its "
                "administrator password file is missing. Move that folder away and run the "
                "installer again to create a new database."
            )
        root_password = secret_path.read_text(encoding="utf-8").strip()
    else:
        root_password = secrets.token_hex(16)
        log("Initialising the database (this takes a moment)...")
        result = _run(
            [str(initialiser), f"--datadir={database_data_dir()}", f"--password={root_password}"],
            timeout=600,
        )
        if result.returncode != 0 or not _initialised(database_data_dir()):
            raise SetupError(
                "Initialising the database failed: "
                + ((result.stdout or "") + (result.stderr or "")).strip()[-400:]
            )
        secret_path.write_text(root_password, encoding="utf-8", newline="\n")

    database_ini().write_text(render_database_ini(port), encoding="utf-8", newline="\n")

    if service_state(DB_SERVICE) is None:
        log(f"Registering the {DB_SERVICE} service on port {port}...")
        result = _run([str(daemon), "--install", DB_SERVICE, f"--defaults-file={database_ini()}"])
        if result.returncode != 0:
            raise SetupError(
                "Registering the database service failed: "
                + ((result.stdout or "") + (result.stderr or "")).strip()[-300:]
            )
    start_database_service(log)
    return root_password


def ensure_database_objects(
    log,
    *,
    port: int,
    root_password: str,
    app_password: str,
    host: str = "127.0.0.1",
) -> bool:
    """Create the BaseSentinel database and user if missing.

    Returns True when the database already existed (nothing was created).
    """
    import pymysql

    try:
        connection = pymysql.connect(
            host=host,
            port=port,
            user="root",
            password=root_password,
            connect_timeout=10,
            charset="utf8mb4",
        )
    except (pymysql.err.MySQLError, OSError) as exc:
        raise SetupError(f"Could not sign in to the database server on port {port}: {exc}") from exc

    try:
        with connection.cursor() as cursor:
            cursor.execute("SHOW DATABASES LIKE %s", (DB_NAME,))
            existed = cursor.fetchone() is not None
            if existed:
                log(f"The database '{DB_NAME}' already exists; not creating it.")
            else:
                log(f"Creating the database '{DB_NAME}'...")
                cursor.execute(
                    f"CREATE DATABASE `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"
                )
            for account_host in ("localhost", "127.0.0.1"):
                account = f"'{DB_USER}'@'{account_host}'"
                cursor.execute(f"CREATE USER IF NOT EXISTS {account} IDENTIFIED BY %s", (app_password,))
                cursor.execute(f"ALTER USER {account} IDENTIFIED BY %s", (app_password,))
                cursor.execute(f"GRANT ALL PRIVILEGES ON `{DB_NAME}`.* TO {account}")
            cursor.execute("FLUSH PRIVILEGES")
        connection.commit()
    except pymysql.err.MySQLError as exc:
        raise SetupError(f"Could not prepare the database: {exc}") from exc
    finally:
        connection.close()
    return existed


def managed_instance_present() -> bool:
    return service_state(DB_SERVICE) is not None or _initialised(database_data_dir())


def ensure_database(existing: dict[str, str], log) -> dict[str, str]:
    """Return working database settings, creating only what is missing."""
    keys = server_setup.DATABASE_KEYS

    # 1. This computer already has a configured database: use it as it is.
    if existing.get("DB_USER") and existing.get("DB_HOST"):
        current = {key: existing[key] for key in keys if key in existing}
        if service_state(DB_SERVICE) not in (None, SERVICE_RUNNING):
            start_database_service(log)  # stopped for the upgrade
        try:
            server_setup.check_database_connection(current)
        except SetupError as exc:
            if not managed_instance_present():
                raise SetupError(
                    f"The database in the existing configuration cannot be reached: {exc}"
                ) from exc
            log(f"The configured database does not accept the saved login ({exc}); repairing it.")
        else:
            log("Existing BaseSentinel database found and working; nothing to create.")
            return current

    # 2. The database instance this installer created earlier: reuse it.
    if managed_instance_present():
        log("The BaseSentinel database server is already installed on this computer; reusing it.")
        port = configured_database_port()
        if service_state(DB_SERVICE) is None:
            root_password = install_managed_instance(log, port)
        else:
            start_database_service(log)
            secret_path = root_secret_file()
            if not secret_path.is_file():
                raise SetupError(
                    f"The administrator password file {secret_path} is missing, so the "
                    "database login cannot be repaired automatically."
                )
            root_password = secret_path.read_text(encoding="utf-8").strip()
    else:
        # 3. Nothing yet: install the bundled MariaDB as its own service.
        port = choose_database_port()
        if port != DEFAULT_DB_PORT:
            log(f"Port {DEFAULT_DB_PORT} is in use by another program; using port {port}.")
        root_password = install_managed_instance(log, port)

    app_password = existing.get("DB_PASSWORD") or secrets.token_hex(24)
    ensure_database_objects(log, port=port, root_password=root_password, app_password=app_password)
    return {
        "DB_HOST": "127.0.0.1",
        "DB_PORT": str(port),
        "DB_NAME": DB_NAME,
        "DB_USER": DB_USER,
        "DB_PASSWORD": app_password,
    }


# --------------------------------------------------------------------------- #
# Provisioning
# --------------------------------------------------------------------------- #

def wait_for_server(host: str, port: int, *, timeout: float = 90) -> None:
    shown = "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host
    url = f"http://{shown}:{port}/login"
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001 - keep polling until the deadline
            last_error = str(exc)
        time.sleep(1.5)
    raise SetupError(
        f"The server was started but did not answer at {url} ({last_error}). "
        f"See {server_setup.log_directory() or 'the server log'}."
    )


def provision(answers: Answers, log) -> None:
    server_setup._require_admin()
    home = server_setup.server_home()
    if home is None:
        raise SetupError(
            "Installation is available for the installed server. "
            "Set BASESENTINEL_SERVER_HOME to use it from source."
        )
    home.mkdir(parents=True, exist_ok=True)
    server_setup.restrict_to_administrators(home)

    existing = server_setup.read_env(home / server_setup.ENV_FILE_NAME)
    database = ensure_database(existing, log)

    host = answers.listen_host or existing.get("BASESENTINEL_SERVER_HOST") or "127.0.0.1"
    port = answers.listen_port or int(existing.get("BASESENTINEL_SERVER_PORT") or 5000)
    settings = {
        **existing,  # keep anything the operator added by hand
        "SECRET_KEY": existing.get("SECRET_KEY") or server_setup.generate_secret(),
        "PAIRING_CODE_PEPPER": existing.get("PAIRING_CODE_PEPPER") or server_setup.generate_secret(),
        **database,
        "BASESENTINEL_SERVER_HOST": host,
        "BASESENTINEL_SERVER_PORT": str(port),
    }
    if settings != existing:
        server_setup.write_env(settings)
        log("Configuration saved.")
    for key, value in settings.items():
        os.environ[key] = value

    app = server_setup.build_app(settings)
    log("Applying database migrations...")
    server_setup.run_migrations(app)

    if server_setup.active_admin_exists(app):
        log("An administrator account already exists; not creating one.")
    elif answers.admin_username:
        server_setup.create_admin_user(app, answers.admin_username, answers.admin_password)
        log(f"Administrator '{answers.admin_username}' created.")
    else:
        raise SetupError("No administrator account exists and none was provided.")

    if host not in server_setup.LOOPBACK_HOSTS and answers.open_firewall:
        server_setup.set_firewall_rule(port)
        log(f"Windows Firewall now allows incoming connections to port {port}.")

    log("Starting the BaseSentinel server and registering it to start at Windows boot...")
    server_setup.install_service()
    wait_for_server(host, port)
    log("BaseSentinel server is running.")


def run_install(answers_path: Path | None) -> int:
    log_dir = None
    try:
        log_dir = server_setup.log_directory()
    except SetupError:
        pass
    log = SetupLog(log_dir / "setup.log" if log_dir else None)
    log("BaseSentinel server installation started.")
    try:
        provision(load_answers(answers_path), log)
    except SetupError as exc:
        log(f"ERROR: {exc}")
        return 1
    except Exception:  # noqa: BLE001 - the installer needs the reason in the log
        log("ERROR: unexpected failure:\n" + traceback.format_exc())
        return 2
    log("Installation finished.")
    return 0


def run_uninstall() -> int:
    """Remove the services. The configuration, logs and database files are kept.

    Every step runs even when an earlier one fails, so a problem with the server
    task can never leave the database service behind.
    """
    log_dir = None
    try:
        log_dir = server_setup.log_directory()
    except SetupError:
        pass
    log = SetupLog(log_dir / "uninstall.log" if log_dir else None)
    log("BaseSentinel server removal started.")

    steps = (
        ("server task", server_setup.remove_service),
        ("database service", lambda: remove_database_service(log)),
    )
    failures = 0
    for description, step in steps:
        try:
            if step():
                log(f"The BaseSentinel {description} was stopped and removed.")
        except Exception as exc:  # noqa: BLE001 - keep going and report at the end
            failures += 1
            log(f"ERROR while removing the {description}: {exc}")
    log("Removal finished." if not failures else "Removal finished with errors.")
    return 1 if failures else 0
