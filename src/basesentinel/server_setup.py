"""Support for the installed BaseSentinel server (configuration and setup).

The packaged server keeps its private data under ``%ProgramData%\\BaseSentinel\\Server``:
the ``.env`` file with the database credentials and secrets, and the logs. This
module owns that layout and the one-time setup that the installer starts:
database check, migrations, first administrator and the start-at-boot task.

It deliberately imports nothing from the Flask application at module level,
because ``basesentinel.config`` calls :func:`load_environment` while the
package is still being imported.

Console output is plain ASCII: Windows consoles often use a legacy code page.
"""
from __future__ import annotations

import getpass
import os
import secrets
import subprocess
import sys
from pathlib import Path

ENV_FILE_NAME = ".env"
TASK_NAME = "BaseSentinel Server"
FIREWALL_RULE = "BaseSentinelServer"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

DATABASE_KEYS = ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
REQUIRED_KEYS = ("SECRET_KEY", "PAIRING_CODE_PEPPER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER")


class SetupError(RuntimeError):
    """A setup step failed in a way the operator can fix."""


# --------------------------------------------------------------------------- #
# Where things live
# --------------------------------------------------------------------------- #

def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def server_home() -> Path | None:
    """Return the installed server's data directory, or None when run from source."""
    override = os.environ.get("BASESENTINEL_SERVER_HOME")
    if override:
        return Path(override)
    if is_frozen():
        program_data = os.environ.get("PROGRAMDATA")
        if not program_data:
            raise SetupError("The PROGRAMDATA environment variable is not available.")
        return Path(program_data) / "BaseSentinel" / "Server"
    return None


def env_file() -> Path | None:
    home = server_home()
    return None if home is None else home / ENV_FILE_NAME


def log_directory() -> Path | None:
    home = server_home()
    return None if home is None else home / "Logs"


def load_environment() -> Path | None:
    """Load the installed server's .env into the process environment.

    Existing environment variables win, so a value set on the machine can still
    override the file. Interpolation is off: passwords may contain ``$``.
    """
    try:
        path = env_file()
    except SetupError:
        return None  # never fail while the package is being imported
    if path is not None and path.is_file():
        from dotenv import load_dotenv

        load_dotenv(path, override=False, interpolate=False)
    return path


# --------------------------------------------------------------------------- #
# .env reading and writing
# --------------------------------------------------------------------------- #

def read_env(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    from dotenv import dotenv_values

    return {
        key: value
        for key, value in dotenv_values(path, interpolate=False).items()
        if value is not None
    }


def _quote(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise SetupError("Configuration values must not contain line breaks.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_env(values: dict[str, str]) -> str:
    lines = [
        "# BaseSentinel server configuration. Keep this file private.",
        "",
    ]
    lines.extend(f"{key}={_quote(value)}" for key, value in values.items())
    return "\n".join(lines) + "\n"


def generate_secret() -> str:
    return secrets.token_hex(32)


def restrict_to_administrators(path: Path) -> None:
    """Allow only SYSTEM and Administrators to access a directory (Windows)."""
    if os.name != "nt":
        return
    from basesentinel_windows.startup import _hidden_subprocess_kwargs, windows_system_executable

    result = subprocess.run(
        [
            windows_system_executable("icacls.exe"),
            str(path),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        **_hidden_subprocess_kwargs(),
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()[-300:]
        raise SetupError(f"Could not restrict access to {path}. {details}")


def write_env(values: dict[str, str]) -> Path:
    home = server_home()
    if home is None:
        raise SetupError(
            "Setup is available for the installed server. "
            "Set BASESENTINEL_SERVER_HOME to use it from source."
        )
    home.mkdir(parents=True, exist_ok=True)
    restrict_to_administrators(home)
    path = home / ENV_FILE_NAME
    temporary = home / (ENV_FILE_NAME + ".tmp")
    temporary.write_text(render_env(values), encoding="utf-8", newline="\n")
    os.replace(temporary, path)
    return path


def missing_settings() -> list[str]:
    return [key for key in REQUIRED_KEYS if not os.environ.get(key)]


def require_configuration() -> None:
    missing = missing_settings()
    if missing:
        raise SetupError(
            "The server is not configured (missing: " + ", ".join(missing) + "). "
            "Run 'BaseSentinelServer.exe setup' first."
        )


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #

def check_database_connection(settings: dict[str, str]) -> None:
    import pymysql

    host = settings.get("DB_HOST", "127.0.0.1")
    port = int(settings.get("DB_PORT", "3305"))
    name = settings.get("DB_NAME", "basesentinel")
    try:
        connection = pymysql.connect(
            host=host,
            port=port,
            user=settings.get("DB_USER", ""),
            password=settings.get("DB_PASSWORD", ""),
            database=name,
            connect_timeout=5,
        )
    except pymysql.err.OperationalError as exc:
        code = exc.args[0] if exc.args else None
        if code == 1049:
            raise SetupError(
                f"The database '{name}' does not exist on {host}:{port}. "
                f"Create it first, for example: CREATE DATABASE `{name}` "
                "CHARACTER SET utf8mb4;"
            ) from exc
        if code == 1045:
            raise SetupError("The database rejected that user name or password.") from exc
        raise SetupError(f"Could not connect to the database at {host}:{port}: {exc}") from exc
    except (pymysql.err.MySQLError, OSError) as exc:
        raise SetupError(f"Could not connect to the database at {host}:{port}: {exc}") from exc

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    finally:
        connection.close()


def build_app(settings: dict[str, str] | None = None):
    """Create the Flask app, optionally from explicit settings.

    ``basesentinel.config.Config`` reads the environment when the package is
    imported, which is before a fresh installation has written its .env. Setup
    therefore passes the freshly collected settings explicitly.
    """
    from basesentinel import create_app

    if settings is None:
        return create_app()

    from sqlalchemy import URL

    class RuntimeConfig:
        SECRET_KEY = settings["SECRET_KEY"]
        PAIRING_CODE_PEPPER = settings["PAIRING_CODE_PEPPER"]
        SQLALCHEMY_DATABASE_URI = URL.create(
            drivername="mysql+pymysql",
            username=settings["DB_USER"],
            password=settings.get("DB_PASSWORD", ""),
            host=settings["DB_HOST"],
            port=int(settings["DB_PORT"]),
            database=settings["DB_NAME"],
        )
        SQLALCHEMY_TRACK_MODIFICATIONS = False

    return create_app(RuntimeConfig)


def migrations_directory() -> Path:
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "migrations"
    return Path(__file__).resolve().parents[2] / "migrations"


def run_migrations(app) -> None:
    from flask_migrate import upgrade

    directory = migrations_directory()
    if not directory.is_dir():
        raise SetupError(f"The database migrations were not found at {directory}.")
    try:
        with app.app_context():
            upgrade(directory=str(directory))
    except Exception as exc:  # noqa: BLE001 - surface any Alembic/driver failure to the operator
        raise SetupError(f"Database migration failed: {exc}") from exc


def active_admin_exists(app) -> bool:
    from sqlalchemy import select
    from sqlalchemy.exc import SQLAlchemyError

    from basesentinel import db
    from basesentinel.models import User

    try:
        with app.app_context():
            found = db.session.scalar(
                select(User.id).where(User.role == "admin", User.is_active.is_(True)).limit(1)
            )
    except SQLAlchemyError as exc:
        raise SetupError(
            "The database schema is not ready. Apply the database migrations first "
            "(BaseSentinelServer.exe migrate)."
        ) from exc
    return found is not None


def create_admin_user(app, username: str, password: str) -> None:
    from basesentinel.services.users import UserAlreadyExistsError, UserService

    try:
        with app.app_context():
            UserService.create_user(username, password, role="admin")
    except UserAlreadyExistsError as exc:
        raise SetupError(f"The user name '{username}' is already taken.") from exc
    except ValueError as exc:
        raise SetupError(str(exc)) from exc


# --------------------------------------------------------------------------- #
# Windows: start at boot and firewall
# --------------------------------------------------------------------------- #

def _require_admin() -> None:
    if os.name != "nt":
        return
    from basesentinel_windows.startup import is_admin

    if not is_admin():
        raise SetupError("This step needs an elevated prompt. Run it as Administrator.")


def service_command() -> list[str]:
    if is_frozen():
        return [sys.executable, "run"]
    return [sys.executable, "-m", "basesentinel.server", "run"]


def stop_service() -> None:
    from basesentinel_windows.startup import end_task, is_task_running, task_exists

    if task_exists(TASK_NAME) and is_task_running(TASK_NAME):
        end_task(TASK_NAME)


def install_service() -> None:
    """Register the server as a SYSTEM task that starts at boot, then start it."""
    _require_admin()
    from basesentinel_windows.startup import (
        allow_users_to_read_task,
        register_system_boot_task,
        run_task,
    )

    home = server_home() or Path.cwd()
    try:
        stop_service()  # a running server must restart to pick up a new .env
    except RuntimeError:
        pass
    register_system_boot_task(
        TASK_NAME,
        service_command(),
        working_directory=home,
        description="Start the BaseSentinel server when Windows boots.",
    )
    try:
        allow_users_to_read_task(TASK_NAME)  # lets 'startup-status' work without elevation
    except RuntimeError:
        pass
    run_task(TASK_NAME)


def remove_service() -> bool:
    _require_admin()
    from basesentinel_windows.startup import remove_task, task_exists

    existed = task_exists(TASK_NAME)
    if existed:
        try:
            stop_service()
        except RuntimeError:
            pass
        remove_task(TASK_NAME)
    remove_firewall_rule()
    return existed


def _netsh(arguments: list[str]) -> subprocess.CompletedProcess[str]:
    from basesentinel_windows.startup import _hidden_subprocess_kwargs, windows_system_executable

    return subprocess.run(
        [windows_system_executable("netsh.exe"), "advfirewall", "firewall", *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        **_hidden_subprocess_kwargs(),
    )


def remove_firewall_rule() -> None:
    if os.name != "nt":
        return
    _netsh(["delete", "rule", f"name={FIREWALL_RULE}"])  # a missing rule is fine


def set_firewall_rule(port: int) -> None:
    _require_admin()
    remove_firewall_rule()
    result = _netsh(
        [
            "add",
            "rule",
            f"name={FIREWALL_RULE}",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            f"localport={port}",
            "profile=private,domain",
        ]
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()[-300:]
        raise SetupError(f"Could not add the Windows Firewall rule. {details}")


# --------------------------------------------------------------------------- #
# Console wizard
# --------------------------------------------------------------------------- #

class ConsolePrompter:
    def say(self, message: str = "") -> None:
        print(message)

    def ask(
        self,
        prompt: str,
        default: str | None = None,
        *,
        secret: bool = False,
        allow_empty: bool = False,
    ) -> str:
        suffix = f" [{default}]" if default and not secret else ""
        while True:
            if secret:
                value = getpass.getpass(f"{prompt}: ")
            else:
                value = input(f"{prompt}{suffix}: ").strip()
            if value:
                return value
            if default is not None and not secret:
                return default
            if allow_empty:
                return ""
            print("A value is required.")

    def confirm(self, prompt: str, default: bool = True) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            answer = input(f"{prompt} [{hint}]: ").strip().lower()
            if not answer:
                return default
            if answer in {"y", "yes"}:
                return True
            if answer in {"n", "no"}:
                return False


def _ask_port(prompter, prompt: str, default: str) -> str:
    while True:
        value = prompter.ask(prompt, default)
        if value.isdigit() and 1 <= int(value) <= 65535:
            return value
        prompter.say("Enter a port number between 1 and 65535.")


def _ask_settings(prompter, existing: dict[str, str]) -> dict[str, str]:
    prompter.say("Database (an existing MariaDB/MySQL server and an empty database):")
    host = prompter.ask("  Database host", existing.get("DB_HOST", "127.0.0.1"))
    port = _ask_port(prompter, "  Database port", existing.get("DB_PORT", "3305"))
    name = prompter.ask("  Database name", existing.get("DB_NAME", "basesentinel"))
    user = prompter.ask("  Database user", existing.get("DB_USER"))
    keep_hint = " (Enter keeps the current one)" if existing.get("DB_PASSWORD") else ""
    password = prompter.ask(f"  Database password{keep_hint}", secret=True, allow_empty=True)
    if not password:
        password = existing.get("DB_PASSWORD", "")

    prompter.say("")
    prompter.say("Web server (127.0.0.1 = this computer only; 0.0.0.0 = all network interfaces):")
    listen_host = prompter.ask(
        "  Listen address", existing.get("BASESENTINEL_SERVER_HOST", "127.0.0.1")
    )
    listen_port = _ask_port(
        prompter, "  Listen port", existing.get("BASESENTINEL_SERVER_PORT", "5000")
    )

    return {
        "SECRET_KEY": existing.get("SECRET_KEY") or generate_secret(),
        "PAIRING_CODE_PEPPER": existing.get("PAIRING_CODE_PEPPER") or generate_secret(),
        "DB_HOST": host,
        "DB_PORT": port,
        "DB_NAME": name,
        "DB_USER": user,
        "DB_PASSWORD": password,
        "BASESENTINEL_SERVER_HOST": listen_host,
        "BASESENTINEL_SERVER_PORT": listen_port,
    }


def _collect_verified_settings(prompter, existing: dict[str, str]) -> tuple[dict[str, str], bool]:
    """Return (settings, changed). Loops until the database accepts the settings."""
    keep = bool(existing) and not missing_keys(existing)
    if keep:
        keep = prompter.confirm("An existing configuration was found. Keep it?", True)
    while True:
        settings = dict(existing) if keep else _ask_settings(prompter, existing)
        prompter.say("Checking the database connection...")
        try:
            check_database_connection(settings)
        except SetupError as exc:
            prompter.say(f"  {exc}")
            if not prompter.confirm("Enter the settings again?", True):
                raise
            keep = False
            existing = {**existing, **{k: v for k, v in settings.items() if k != "DB_PASSWORD"}}
            continue
        prompter.say("  Database connection OK.")
        return settings, not keep


def missing_keys(values: dict[str, str]) -> list[str]:
    return [key for key in REQUIRED_KEYS if not values.get(key)]


def _create_first_admin(prompter, app) -> None:
    prompter.say("")
    prompter.say("Create the first administrator (used to sign in to the web interface).")
    prompter.say("The password must contain at least 12 characters.")
    while True:
        username = prompter.ask("  Administrator user name", "admin")
        password = prompter.ask("  Password", secret=True)
        if password != prompter.ask("  Repeat password", secret=True):
            prompter.say("  The passwords do not match.")
            continue
        try:
            create_admin_user(app, username, password)
        except SetupError as exc:
            prompter.say(f"  {exc}")
            continue
        prompter.say("  Administrator created.")
        return


def run_setup(prompter=None) -> None:
    prompter = prompter or ConsolePrompter()
    _require_admin()
    home = server_home()
    if home is None:
        raise SetupError(
            "Setup is available for the installed server. "
            "Set BASESENTINEL_SERVER_HOME to use it from source."
        )

    prompter.say("BaseSentinel server setup")
    prompter.say("=========================")
    prompter.say(f"Configuration folder: {home}")
    prompter.say("")

    existing = read_env(home / ENV_FILE_NAME)
    settings, changed = _collect_verified_settings(prompter, existing)
    if changed or not (home / ENV_FILE_NAME).is_file():
        path = write_env(settings)
        prompter.say(f"Configuration saved to {path}")
    settings.setdefault("DB_PASSWORD", "")
    settings.setdefault("BASESENTINEL_SERVER_HOST", "127.0.0.1")
    settings.setdefault("BASESENTINEL_SERVER_PORT", "5000")
    for key, value in settings.items():
        os.environ[key] = value

    app = build_app(settings)

    prompter.say("")
    prompter.say("The database schema must match this server version.")
    prompter.say("When upgrading an existing installation, back up the database first.")
    if prompter.confirm("Apply the database migrations now?", True):
        prompter.say("Applying migrations...")
        run_migrations(app)
        prompter.say("  Migrations applied.")

    if not active_admin_exists(app):
        _create_first_admin(prompter, app)

    host = settings["BASESENTINEL_SERVER_HOST"]
    port = int(settings["BASESENTINEL_SERVER_PORT"])
    if host not in LOOPBACK_HOSTS:
        prompter.say("")
        if prompter.confirm(
            f"Allow incoming connections to TCP port {port} in Windows Firewall "
            "(private and domain networks)?",
            True,
        ):
            set_firewall_rule(port)
            prompter.say("  Firewall rule added.")

    prompter.say("")
    prompter.say("Starting the server and registering it to start at Windows boot...")
    install_service()

    shown_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    prompter.say("")
    prompter.say("Setup finished.")
    prompter.say(f"  Web interface:  http://{shown_host}:{port}/")
    prompter.say(f"  Server log:     {home / 'Logs' / 'server.log'}")
    prompter.say("")
    prompter.say("Agents on other computers must reach the server over HTTPS. Put a reverse")
    prompter.say("proxy with a TLS certificate in front of this port; the server itself")
    prompter.say("does not terminate TLS.")


def run_create_admin(prompter=None) -> None:
    prompter = prompter or ConsolePrompter()
    require_configuration()
    app = build_app()
    prompter.say("Create an administrator account (password: at least 12 characters).")
    _create_first_admin(prompter, app)
