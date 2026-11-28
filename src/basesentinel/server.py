from __future__ import annotations

import argparse
import logging
import os
import platform
import socket
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from basesentinel import server_setup
from basesentinel_windows.startup import (
    task_exists,
    register_logon_task,
    remove_task,
    run_task,
    disable_task,
    end_task,
)


_TASK_NAME = "BaseSentinel Server"


def _windowless_interpreter() -> str:
    executable = Path(sys.executable)
    if os.name == "nt" and executable.name.lower() == "python.exe":
        candidate = executable.with_name("pythonw.exe")
        if candidate.is_file():
            return str(candidate)
    return str(executable)


def _log_path() -> Path:
    configured = server_setup.log_directory()
    if configured is not None:
        configured.mkdir(parents=True, exist_ok=True)
        return configured / "server.log"
    root = os.environ.get("LOCALAPPDATA") or os.environ.get("PROGRAMDATA")
    if not root:
        raise RuntimeError("LOCALAPPDATA and PROGRAMDATA are not available for the BaseSentinel server log.")
    directory = Path(root) / "BaseSentinel" / "Logs"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "server.log"


def _configure_logging() -> logging.Logger:
    handler = RotatingFileHandler(
        _log_path(),
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[handler],
        force=True,
    )
    return logging.getLogger("basesentinel.server")


def _validate_server_options(host: str, port: int, threads: int) -> None:
    if not host.strip():
        raise ValueError("Server host must not be empty.")
    if not 1 <= port <= 65535:
        raise ValueError("Server port must be between 1 and 65535.")
    if not 1 <= threads <= 128:
        raise ValueError("Server thread count must be between 1 and 128.")


def run_server(args) -> int:
    _validate_server_options(args.host, args.port, args.threads)
    logger = _configure_logging()
    if server_setup.is_frozen():
        missing = server_setup.missing_settings()
        if missing:
            logger.error(
                "The server is not configured (missing: %s). Run 'BaseSentinelServer.exe setup'.",
                ", ".join(missing),
            )
            return 1
    try:
        from basesentinel import create_app
        from waitress import serve

        app = create_app()
        logger.info(
            "Starting BaseSentinel server on %s:%s with %s worker thread(s).",
            args.host,
            args.port,
            args.threads,
        )
        serve(
            app,
            host=args.host,
            port=args.port,
            threads=args.threads,
            expose_tracebacks=False,
        )
    except KeyboardInterrupt:
        logger.info("BaseSentinel server stopped by the console.")
        return 0
    except Exception:
        logger.exception("BaseSentinel server terminated unexpectedly.")
        return 1
    return 0


def _port_is_listening(host: str, port: int) -> bool:
    probe_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    try:
        with socket.create_connection((probe_host, port), timeout=0.5):
            return True
    except OSError:
        return False


def install_startup(args) -> int:
    try:
        _validate_server_options(args.host, args.port, args.threads)
        executable = _windowless_interpreter()
        register_logon_task(
            _TASK_NAME,
            [
                executable,
                "-m",
                "basesentinel.server",
                "run",
                "--host",
                args.host,
                "--port",
                str(args.port),
                "--threads",
                str(args.threads),
            ],
            working_directory=Path.cwd(),
            description="Start the BaseSentinel server after the current user signs in.",
            restart_on_failure=True,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Could not install BaseSentinel server automatic startup: {exc}")
        return 1

    print("BaseSentinel server automatic startup is installed for the current Windows user.")
    print(f"Server address: {args.host}:{args.port}")
    print(f"Server log: {_log_path()}")
    if _port_is_listening(args.host, args.port):
        print("The configured port is already accepting connections; the server was not started twice.")
    else:
        try:
            run_task(_TASK_NAME)
            print("Windows Task Scheduler was asked to start the server now.")
        except RuntimeError as exc:
            print(f"The startup task is installed, but could not be started now: {exc}")
            print("It will still run at the next Windows sign-in.")
    return 0


def remove_startup(args) -> int:
    try:
        removed = remove_task(_TASK_NAME)
    except RuntimeError as exc:
        print(f"Could not remove BaseSentinel server automatic startup: {exc}")
        return 1

    if removed:
        print("BaseSentinel server automatic startup has been removed.")
        print("An already running server process is not stopped.")
    else:
        print("BaseSentinel server automatic startup was not installed.")
    return 0


def stop_server(args) -> int:
    """Stop the currently running server task without changing its logon trigger."""
    if not _port_is_listening(args.host, args.port):
        print(f"BaseSentinel server is already stopped (TCP port {args.port} is not accepting connections).")
        return 0
    try:
        if not task_exists(_TASK_NAME):
            print("The server is accepting connections, but its automatic-start task is not registered.")
            print("This command can stop the Task Scheduler instance only.")
            return 1
        end_task(_TASK_NAME)
    except RuntimeError as exc:
        print(f"Could not stop BaseSentinel server: {exc}")
        return 1
    print("Windows Task Scheduler was asked to stop the BaseSentinel server.")
    print("Automatic startup after sign-in remains enabled.")
    return 0


def stop_automatic_startup(args) -> int:
    """Disable the logon task while leaving a running server untouched."""
    try:
        disabled = disable_task(_TASK_NAME)
    except RuntimeError as exc:
        print(f"Could not disable BaseSentinel server automatic startup: {exc}")
        return 1
    if disabled:
        print("BaseSentinel server automatic startup has been disabled.")
        print("A server process that is already running has not been stopped.")
    else:
        print("BaseSentinel server automatic startup is not installed.")
    return 0


def startup_status(args) -> int:
    try:
        installed = task_exists(_TASK_NAME)
    except RuntimeError as exc:
        print(f"Could not read BaseSentinel server startup status: {exc}")
        return 1

    print(f"Automatic startup: {'installed' if installed else 'not installed'}")
    if _port_is_listening(args.host, args.port):
        print(f"TCP port {args.port}: accepting connections")
    else:
        print(f"TCP port {args.port}: not accepting connections")
    print(f"Server log: {_log_path()}")
    return 0


def _run_setup_step(action) -> int:
    try:
        action()
    except server_setup.SetupError as exc:
        print(f"Error: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    return 0


def _wait_for_enter() -> None:
    # The installer opens this in its own console window, which would otherwise
    # disappear before the result can be read.
    try:
        input("\nPress Enter to close this window...")
    except EOFError:
        pass


def setup_server(args) -> int:
    """Interactive first-time setup: database, migrations, first admin, start at boot."""
    code = _run_setup_step(server_setup.run_setup)
    if server_setup.is_frozen():
        _wait_for_enter()
    return code


def check_database(args) -> int:
    def action():
        server_setup.require_configuration()
        server_setup.check_database_connection(
            {key: os.environ.get(key, "") for key in server_setup.DATABASE_KEYS}
        )
        print("Database connection OK.")

    return _run_setup_step(action)


def migrate_database(args) -> int:
    def action():
        server_setup.require_configuration()
        print("Applying database migrations...")
        server_setup.run_migrations(server_setup.build_app())
        print("Migrations applied.")

    return _run_setup_step(action)


def create_admin(args) -> int:
    return _run_setup_step(server_setup.run_create_admin)


def remove_service(args) -> int:
    def action():
        if server_setup.remove_service():
            print("The BaseSentinel server task was stopped and removed.")
        else:
            print("The BaseSentinel server task was not installed.")

    return _run_setup_step(action)


def install_server(args) -> int:
    """Unattended installation (database, configuration, admin, start at boot)."""
    from basesentinel import server_install

    return server_install.run_install(args.answers_file)


def uninstall_server(args) -> int:
    """Remove the server and database services; configuration and data are kept."""
    from basesentinel import server_install

    return server_install.run_uninstall()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="basesentinel-server")
    commands = parser.add_subparsers(dest="command", required=True)

    run_parser = commands.add_parser(
        "run",
        help="Run the BaseSentinel web/API server with Waitress.",
    )
    run_parser.add_argument(
        "--host",
        default=os.getenv("BASESENTINEL_SERVER_HOST", "127.0.0.1"),
        help="Interface address to bind (default: 127.0.0.1).",
    )
    run_parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("BASESENTINEL_SERVER_PORT", "5000")),
        help="TCP port to listen on (default: 5000).",
    )
    run_parser.add_argument("--threads", type=int, default=8, help="Waitress worker threads (default: 8).")
    run_parser.set_defaults(handler=run_server)

    install_parser = commands.add_parser(
        "startup-install",
        help="Start the BaseSentinel server after the current user signs in.",
    )
    install_parser.add_argument(
        "--host",
        default=os.getenv("BASESENTINEL_SERVER_HOST", "127.0.0.1"),
        help="Interface address to bind (default: 127.0.0.1).",
    )
    install_parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("BASESENTINEL_SERVER_PORT", "5000")),
        help="TCP port to listen on (default: 5000).",
    )
    install_parser.add_argument("--threads", type=int, default=8, help="Waitress worker threads (default: 8).")
    install_parser.set_defaults(handler=install_startup)

    remove_parser = commands.add_parser(
        "startup-remove",
        help="Remove the server's automatic Windows startup task.",
    )
    remove_parser.set_defaults(handler=remove_startup)

    stop_parser = commands.add_parser(
        "stop",
        help="Stop the currently running server without disabling automatic startup.",
    )
    stop_parser.add_argument(
        "--host",
        default=os.getenv("BASESENTINEL_SERVER_HOST", "127.0.0.1"),
        help="Server host used to check whether the server is running.",
    )
    stop_parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("BASESENTINEL_SERVER_PORT", "5000")),
        help="Server port used to check whether the server is running.",
    )
    stop_parser.set_defaults(handler=stop_server)

    install_parser = commands.add_parser(
        "install",
        help="Unattended installation used by the installer (database, admin, start at boot).",
    )
    install_parser.add_argument(
        "--answers-file",
        type=Path,
        default=None,
        help="JSON file written by the installer (administrator account, network access).",
    )
    install_parser.set_defaults(handler=install_server)
    commands.add_parser(
        "uninstall",
        help="Remove the server and database services (configuration and data are kept).",
    ).set_defaults(handler=uninstall_server)
    commands.add_parser(
        "setup",
        help="Interactive first-time setup (database, migrations, first admin, start at boot).",
    ).set_defaults(handler=setup_server)
    commands.add_parser(
        "check-db",
        help="Check the configured database connection.",
    ).set_defaults(handler=check_database)
    commands.add_parser(
        "migrate",
        help="Apply database migrations (back up the database first).",
    ).set_defaults(handler=migrate_database)
    commands.add_parser(
        "create-admin",
        help="Create an administrator account.",
    ).set_defaults(handler=create_admin)
    commands.add_parser(
        "service-remove",
        help="Stop and remove the start-at-boot task and its firewall rule.",
    ).set_defaults(handler=remove_service)

    startup_stop_parser = commands.add_parser(
        "startup-stop",
        help="Disable automatic server startup after Windows sign-in.",
    )
    startup_stop_parser.set_defaults(handler=stop_automatic_startup)

    status_parser = commands.add_parser(
        "startup-status",
        help="Show server automatic startup and TCP port status.",
    )
    status_parser.add_argument(
        "--host",
        default=os.getenv("BASESENTINEL_SERVER_HOST", "127.0.0.1"),
    )
    status_parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("BASESENTINEL_SERVER_PORT", "5000")),
    )
    status_parser.set_defaults(handler=startup_status)
    return parser


def main() -> int:
    if platform.system() != "Windows":
        raise SystemExit("The BaseSentinel Windows server launcher currently supports Windows only.")
    args = build_parser().parse_args()
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
