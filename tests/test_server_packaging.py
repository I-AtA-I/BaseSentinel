from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging" / "windows"


def _read(name: str) -> str:
    return (PACKAGING / name).read_text(encoding="utf-8")


def test_server_build_is_a_one_folder_app_that_asks_for_administrator_rights():
    script = _read("build-server.ps1")

    assert '"--onedir"' in script
    assert '"--uac-admin"' in script
    assert "server_main.py" in script
    assert "BaseSentinelServer" in script


def test_server_build_bundles_everything_loaded_at_run_time():
    script = _read("build-server.ps1")

    assert "basesentinel\\templates" in script
    assert "basesentinel\\static" in script
    assert "migrations" in script
    # Alembic imports these from migrations/env.py and the revisions at run time.
    assert '"logging.config"' in script
    assert '"pymysql"' in script
    assert "sqlalchemy.dialects.mysql" in script


def test_server_build_finds_a_per_user_inno_setup():
    assert "Programs\\Inno Setup 6" in _read("build-server.ps1")


def test_server_build_bundles_a_verified_mariadb():
    script = _read("build-server.ps1")

    assert "archive.mariadb.org" in script
    assert "Get-FileHash" in script and "SHA256" in script
    assert "bin\\mariadbd.exe" in script
    assert "bin\\mariadb-install-db.exe" in script
    assert "/DMariaDbDir=" in script
    assert re.search(r'\$MariaDbVersion = "\d+\.\d+\.\d+"', script)


def test_server_installer_provisions_everything_without_a_command_line():
    iss = _read("BaseSentinelServer.iss")

    assert "install --answers-file" in iss          # runs the unattended installation
    assert 'Parameters: "uninstall"' in iss         # removes the services on uninstall
    assert "PrivilegesRequired=admin" in iss
    assert "BaseSentinel-Server-Setup" in iss
    assert r"{app}\mariadb" in iss                  # the bundled database is installed
    assert "MariaDbDir" in iss


def test_server_installer_asks_in_windows_and_supports_silent_installs():
    iss = _read("BaseSentinelServer.iss")

    for page in ("CreateInputOptionPage", "CreateInputQueryPage"):
        assert page in iss
    for option in ("AdminUser", "AdminPassword", "Port", "ListenAll"):
        assert "CommandLineValue('" + option + "')" in iss
    assert "IsUpgrade()" in iss                      # nothing is asked on an upgrade
    assert "DeleteFile(AnswersPath)" in iss          # the answers file holds a password


def test_server_installer_stops_services_before_replacing_files():
    iss = _read("BaseSentinelServer.iss")

    assert "stop BaseSentinelDB" in iss
    assert "/IM {#AppExe}" in iss


def test_server_and_client_installers_have_different_identities():
    server = re.search(r"AppId=\{\{([0-9A-F-]+)\}", _read("BaseSentinelServer.iss"))
    client = re.search(r"AppId=\{\{([0-9A-F-]+)\}", _read("BaseSentinel.iss"))

    assert server and client
    assert server.group(1) != client.group(1)


def test_server_entry_point_starts_the_server_main():
    assert "from basesentinel.server import main" in _read("server_main.py")


def test_server_workflow_installs_upgrades_and_uninstalls_the_real_installer():
    workflow = (ROOT / ".github" / "workflows" / "windows-server-installer.yml").read_text(encoding="utf-8")

    assert "/VERYSILENT" in workflow
    assert "BaseSentinelDB" in workflow
    assert "unins000.exe" in workflow
    assert "nothing to create" in workflow
