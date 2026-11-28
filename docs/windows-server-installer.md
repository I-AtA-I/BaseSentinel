# Windows server installer

`BaseSentinel-Server-Setup.exe` installs everything the BaseSentinel server needs
on a clean Windows 10/11 (64-bit) computer. Nothing has to be installed first and
nothing is typed on a command line: the installer carries its own MariaDB,
creates the database, creates the first administrator and starts the server.

## Installing

Run the installer as an administrator and answer three short pages:

1. **Network access.** *Only this computer* (default) or *other computers on my
   network* (also opens the port in Windows Firewall for private and domain
   networks).
2. **Port** of the web interface (default 5000).
3. **Administrator account.** User name (3-64 characters: `a-z`, `0-9`, `.`,
   `-`, `_`) and a password of at least 12 characters, typed twice.

Then it copies the program, sets up the database, applies the schema, creates
the administrator, registers the server to **start at Windows boot** (before
anyone signs in) and starts it. At the end you can open the web interface.

## The database

The installer first checks whether this computer already has the BaseSentinel
database, and only creates what is missing:

| Situation | What happens |
| --- | --- |
| A working configuration already exists (upgrade) | The database is reused. Nothing is created and nothing is asked. |
| The BaseSentinel database server was installed earlier but the configuration is gone | The existing database server and data are reused; only the login is repaired. |
| Nothing exists yet | MariaDB is installed as its own Windows service, `BaseSentinelDB`, and the `basesentinel` database and user are created. |

The database is its own instance: it listens on **127.0.0.1 only**, on port
**3305** (or the next free port when 3305 is taken), so it never conflicts with
a MariaDB or MySQL server that is already installed. It is not reachable from
the network. Its random passwords are stored only in files that Administrators
and SYSTEM can read.

## Where things are

| What | Where |
| --- | --- |
| Program and bundled MariaDB | `C:\Program Files\BaseSentinel Server` |
| Configuration (`.env`) | `C:\ProgramData\BaseSentinel\Server\.env` |
| Server log and `setup.log` | `C:\ProgramData\BaseSentinel\Server\Logs` |
| Database files and `my.ini` | `C:\ProgramData\BaseSentinel\Database` |
| Windows services | `BaseSentinelDB` (database) and the task `BaseSentinel Server` |

## Upgrading

Run the new installer. It stops the server and the database, replaces the
files, finds the existing database, applies new migrations and starts everything
again. **Back up `C:\ProgramData\BaseSentinel\Database` before upgrading** when
the update contains database migrations.

## Unattended installation

```powershell
.\BaseSentinel-Server-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART `
    /AdminUser=admin /AdminPassword="a-long-password-here" /Port=5000 /ListenAll=0
```

`/ListenAll=1` accepts connections from the network and opens the firewall port.
On an upgrade these options are not needed. Add `/LOG=install.log` for Inno
Setup's own log; the server's setup log is in the Logs folder above.

## HTTPS

The server does not terminate TLS. Agents on other computers must reach it over
HTTPS, so put a reverse proxy with a certificate in front of the web port.

## If the setup fails

The installer says so on its last page. Read
`C:\ProgramData\BaseSentinel\Server\Logs\setup.log`, fix the problem and run the
installer again; every step is safe to repeat. The database's own log is the
`*.err` file in `C:\ProgramData\BaseSentinel\Database\data`.

## Uninstalling

Uninstall **BaseSentinel Server** from Windows Settings. The task, the firewall
rule and the `BaseSentinelDB` service are removed. The configuration, logs and
the **database files are kept**; delete `C:\ProgramData\BaseSentinel` yourself
if you want them gone.

## Administration commands (optional)

`BaseSentinelServer.exe` in the program folder, from an elevated prompt:
`check-db`, `migrate`, `create-admin`, `startup-status`, `stop`, and `setup`
(an interactive alternative that connects to a database you manage yourself).

## Building the installer

On Windows with Python and Inno Setup 6:

```powershell
.\packaging\windows\build-server.ps1
```

The script downloads the MariaDB 10.11 LTS Windows package (checking its SHA-256),
bundles it, and writes `dist\windows-server\installer\BaseSentinel-Server-Setup.exe`
(use `-MariaDbVersion` to pick another release or `-MariaDbZip` for an offline
copy). The server is built as a one-folder application so that stopping the task
stops the whole server. MariaDB is free software under the GPL v2; its license
files are included in the bundle.
