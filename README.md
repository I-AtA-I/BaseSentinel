# BaseSentinel

[![CI](https://github.com/I-AtA-I/BaseSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/I-AtA-I/BaseSentinel/actions/workflows/ci.yml)

A small, self-hosted security monitoring platform for Windows networks.
A lightweight **endpoint agent** collects security-relevant events from each Windows computer and a
**server** with a web interface turns them into events, alerts and reports.

> **Status:** early development (version 0.1.0). Windows 10/11 (64-bit) is the supported platform
> for both the agent and the server.

## Features

**Server**

- Web dashboard with agents, events, alerts, correlated activities and PDF reports
- One-time invitation links and codes for enrolling devices, with optional administrator approval
- Built-in detection rules plus custom rules you define in the web interface
- Alert deduplication and correlation (for example, malware incidents and repeated USB recognition)
- MariaDB/MySQL storage; runs as a Windows service at boot

**Windows agent**

- Reads a fixed allowlist of Windows Security and Microsoft Defender events (no arbitrary log scraping)
- One machine-wide collector running as `LocalSystem` that starts at boot, before anyone signs in
- Durable local queue with checkpoints, so events survive restarts and server outages
- Optional GUI and tray application: enrollment, diagnostics, start/stop, adjustable collection interval
- Credentials protected with Windows DPAPI

## How it works

```
 Windows endpoint                                   BaseSentinel server
┌──────────────────────────┐   HTTPS (events,     ┌─────────────────────────────┐
│ Security / Defender logs │   heartbeat)         │ API ─ ingestion ─ detection │
│          │               │ ───────────────────► │            │                │
│   agent (SYSTEM) ─ queue │                      │   MariaDB ─ web dashboard   │
└──────────────────────────┘                      └─────────────────────────────┘
```

Every collection cycle the agent sends an authenticated heartbeat, reads new events, stores them in a
local SQLite queue and delivers them in batches. The server validates, stores and evaluates each event.

## What is detected

| Source | Event | Result |
| --- | --- | --- |
| Security | Failed sign-ins (4625) | Alert after 5 failures for one account in 5 minutes, and after 10 failures from one source address |
| Security | Successful sign-in (4624), special privileges (4672) | Event only |
| Security | Account created / enabled / deleted, password reset (4720, 4722, 4726, 4724) | Alert |
| Security | Account disabled, password change attempt (4725, 4723) | Event only |
| Security | Member added to / removed from a security group (4732, 4733) | Alert |
| Security | Service installed (4697) | Alert |
| Security | Audit policy changed (4719), Security log cleared (1102) | Alert |
| Security | Firewall setting changed, rule added / modified / deleted (4950, 4946–4948) | Alert |
| Security | USB storage recognized (6416) | Alert per device, labelled flash drive or external disk when Windows reports it |
| Security | New USB keyboard / HID device (6416) | Alert once per device |
| Security | Other USB peripherals (6416) | Event only |
| Defender | Malware detected / remediation failed (1116, 1118) | Critical alert, correlated into one incident |
| Defender | Remediation completed (1117) | Event only |
| Defender | Attack Surface Reduction blocked activity (1121) | Alert |
| Defender | Real-time protection disabled (5001) | Alert |

Notes:

- Only events from the **last 24 hours** are collected on first start or after downtime.
- Malware detection relies on Microsoft Defender's own detections. BaseSentinel does not scan files.
- Windows must have the matching audit policies enabled. The administrator-approved installation
  enables the Success auditing subcategories the collector needs.
- Process execution and command-line telemetry are not collected yet.

More detail: [docs/windows-event-coverage.md](docs/windows-event-coverage.md).

## Quick start (Windows installers)

### 1. Install the server

Run `BaseSentinel-Server-Setup.exe` as an administrator. It bundles its own MariaDB, creates the
database and the first administrator, and starts the server at boot. See
[docs/windows-server-installer.md](docs/windows-server-installer.md) for options, unattended
installation, upgrades and troubleshooting.

Agents on other computers must reach the server over **HTTPS**. The server does not terminate TLS, so
put a reverse proxy with a certificate in front of it. Plain HTTP is accepted only for `localhost`.

### 2. Install the agent

Run the client installer (`BaseSentinel-Client-Setup.exe`) on each Windows computer, then:

1. In the server's web interface open **Agent enrollment** and create an invitation.
2. Open **BaseSentinel Endpoint** and paste the invitation link (or enter the server URL and code).
3. Click **Install system-wide collector** and approve the Windows UAC prompt.

Installers are built by the GitHub Actions workflows in `.github/workflows`; each run uploads the
installer as an artifact.

### 3. Adjust collection settings

The GUI exposes the **collection interval** (5–86400 seconds) and the **delivery batch** (1–500 events).
For the system-wide collector, **Apply settings** reinstalls it with the new values after Administrator
approval.

## Running from source

Requirements: Windows, Python 3.12+, and a MariaDB or MySQL server.

```powershell
py -m pip install -e ".[dev]"
```

Create a `.env` file in the repository root:

```ini
SECRET_KEY=<long random string>
PAIRING_CODE_PEPPER=<long random string>
DB_USER=basesentinel
DB_PASSWORD=<database password>
DB_HOST=127.0.0.1
DB_PORT=3305
DB_NAME=basesentinel
```

Then prepare the database and start the server (default `127.0.0.1:5000`):

```powershell
basesentinel-server migrate
basesentinel-server create-admin
basesentinel-server run --host 127.0.0.1 --port 5000
```

Useful server commands: `check-db`, `startup-install`, `startup-status`, `stop`, `setup`.

### Agent command line

```powershell
basesentinel-agent enroll --server https://siem.example.com --pairing-code XXXX-XXXX-XXXX
basesentinel-agent diagnostics                     # check server, queue and log access
basesentinel-agent collect                         # collect and deliver once
basesentinel-agent run --interval 60 --batch-size 500
basesentinel-agent startup-install                 # machine-wide collector (UAC prompt)
basesentinel-agent startup-status
basesentinel-agent stop
```

The agent GUI is `basesentinel-agent-gui`; the tray application is `basesentinel-agent-tray`.
More in [agent/README.md](agent/README.md) and [docs/windows-agent-tray.md](docs/windows-agent-tray.md).

## Development

```powershell
py -m pytest -q tests --ignore=tests/integration
```

The tests in `tests/integration` need a running MariaDB server. Continuous integration runs the unit
tests on every pull request and builds the Windows installers.

Build the installers on Windows with Python and [Inno Setup 6](https://jrsoftware.org/isinfo.php):

```powershell
.\packaging\windows\build.ps1          # client installer
.\packaging\windows\build-server.ps1   # server installer (bundles MariaDB)
```

### Repository layout

| Path | Contents |
| --- | --- |
| `src/basesentinel` | Server: API, web interface, detection, correlation, database models |
| `src/basesentinel_agent` | Endpoint agent: collector, queue, CLI, GUI, tray |
| `src/basesentinel_windows` | Windows helpers: Task Scheduler, elevation, process control |
| `migrations` | Database migrations |
| `packaging/windows` | PyInstaller and Inno Setup build scripts |
| `docs` | Installation and coverage documentation |
| `tests` | Unit and integration tests |

## Security model

- Agent credentials are individual, revocable and never shared between devices. The system-wide
  collector keeps its token machine-protected (DPAPI) in `ProgramData`, readable only by SYSTEM and
  Administrators.
- The collector runtime is installed read-only for ordinary users.
- Invitation tokens and pairing codes are stored only as keyed hashes and expire.
- Treat event messages as sensitive telemetry. Restrict access to the server and its database.

Please report security issues privately instead of opening a public issue.

## License

<!-- Add a LICENSE file and name the license here, for example: MIT, Apache-2.0 or GPL-3.0. -->
See the [LICENSE](LICENSE) file.
