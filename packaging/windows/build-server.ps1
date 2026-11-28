[CmdletBinding()]
param(
    [string]$OutputDirectory = "",
    # The MariaDB release that is bundled into the installer (an LTS release).
    [string]$MariaDbVersion = "10.11.14",
    # Use an already downloaded MariaDB "winx64" ZIP instead of downloading one.
    [string]$MariaDbZip = ""
)

$ErrorActionPreference = "Stop"
$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $RepositoryRoot "dist\windows-server"
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$WorkDirectory = Join-Path $RepositoryRoot "build\windows-server"
$InstallerScript = Join-Path $PSScriptRoot "BaseSentinelServer.iss"

if ($env:OS -ne "Windows_NT") {
    throw "The BaseSentinel server installer must be built on Windows."
}

$Python = (Get-Command python -ErrorAction Stop).Source

& $Python -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "Could not upgrade pip." }
& $Python -m pip install -e "$($RepositoryRoot)[build]"
if ($LASTEXITCODE -ne 0) { throw "Could not install BaseSentinel build dependencies." }

if (Test-Path $OutputDirectory) {
    Remove-Item $OutputDirectory -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
if (Test-Path $WorkDirectory) {
    Remove-Item $WorkDirectory -Recurse -Force
}
New-Item -ItemType Directory -Path $WorkDirectory -Force | Out-Null

$LogoPath = Join-Path $RepositoryRoot "assets\Logo.png"
if (-not (Test-Path $LogoPath)) {
    throw "BaseSentinel logo was not found at $LogoPath."
}
$IconPath = Join-Path $WorkDirectory "BaseSentinel.ico"
$IconGenerator = "from PIL import Image; import sys; Image.open(sys.argv[1]).convert('RGBA').save(sys.argv[2], format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
& $Python -c $IconGenerator $LogoPath $IconPath
if ($LASTEXITCODE -ne 0) { throw "Could not generate the BaseSentinel application icon." }
Copy-Item $IconPath (Join-Path $OutputDirectory "BaseSentinel.ico") -Force

# One-folder build: a single process, so stopping the server task stops everything
# (a one-file build starts a second process that can survive Task Scheduler's End).
$Source = Join-Path $RepositoryRoot "src\basesentinel"
$Arguments = @(
    "--noconfirm",
    "--clean",
    "--onedir",
    "--console",
    "--uac-admin",
    "--name", "BaseSentinelServer",
    "--icon", $IconPath,
    "--paths", (Join-Path $RepositoryRoot "src"),
    "--distpath", $OutputDirectory,
    "--workpath", (Join-Path $WorkDirectory "BaseSentinelServer"),
    "--specpath", (Join-Path $WorkDirectory "spec"),
    "--add-data", "$(Join-Path $Source 'templates');basesentinel\templates",
    "--add-data", "$(Join-Path $Source 'static');basesentinel\static",
    "--add-data", "$(Join-Path $RepositoryRoot 'migrations');migrations",
    "--collect-submodules", "basesentinel",
    "--collect-submodules", "alembic",
    "--collect-submodules", "sqlalchemy.dialects.mysql",
    "--collect-data", "reportlab",
    "--hidden-import", "pymysql",
    # Alembic loads migrations/env.py at run time; PyInstaller cannot see what it imports.
    "--hidden-import", "logging.config",
    (Join-Path $PSScriptRoot "server_main.py")
)
& $Python -m PyInstaller @Arguments
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed while building BaseSentinelServer."
}

# --- Bundled MariaDB ---------------------------------------------------------
# The installer is self-contained: it carries MariaDB and installs it as its own
# Windows service, so a clean Windows computer needs nothing else.
$MariaDbDirectory = Join-Path $OutputDirectory "mariadb"
$CacheDirectory = Join-Path $RepositoryRoot "build\cache"
New-Item -ItemType Directory -Path $CacheDirectory -Force | Out-Null

if (-not $MariaDbZip) {
    $ZipName = "mariadb-$MariaDbVersion-winx64.zip"
    $MariaDbZip = Join-Path $CacheDirectory $ZipName
    $ReleaseUrl = "https://archive.mariadb.org/mariadb-$MariaDbVersion"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $PreviousProgress = $ProgressPreference
    $ProgressPreference = "SilentlyContinue"   # the progress bar makes Invoke-WebRequest very slow
    try {
        if (-not (Test-Path $MariaDbZip)) {
            Write-Host "Downloading MariaDB $MariaDbVersion ..."
            Invoke-WebRequest -Uri "$ReleaseUrl/winx64-packages/$ZipName" -OutFile $MariaDbZip -UseBasicParsing
        }
        $Expected = $null
        try {
            $Sums = (Invoke-WebRequest -Uri "$ReleaseUrl/sha256sums.txt" -UseBasicParsing).Content
            $Line = ($Sums -split "`n") | Where-Object { $_ -match [regex]::Escape($ZipName) } | Select-Object -First 1
            if ($Line) { $Expected = ($Line.Trim() -split "\s+")[0].ToLowerInvariant() }
        } catch {
            Write-Warning "Could not download the MariaDB checksum list: $($_.Exception.Message)"
        }
    } finally {
        $ProgressPreference = $PreviousProgress
    }
    $Actual = (Get-FileHash $MariaDbZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected) {
        if ($Expected -ne $Actual) {
            Remove-Item $MariaDbZip -Force
            throw "The downloaded MariaDB package failed its SHA-256 check (expected $Expected, got $Actual). It was deleted; run the script again."
        }
        Write-Host "MariaDB package SHA-256 verified."
    } else {
        Write-Warning "MariaDB checksum not verified. SHA-256 of the package: $Actual"
    }
} elseif (-not (Test-Path $MariaDbZip)) {
    throw "The MariaDB package $MariaDbZip was not found."
}

$ExtractDirectory = Join-Path $WorkDirectory "mariadb-extract"
if (Test-Path $ExtractDirectory) { Remove-Item $ExtractDirectory -Recurse -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($MariaDbZip, $ExtractDirectory)
$MariaDbRoot = Get-ChildItem $ExtractDirectory -Directory | Select-Object -First 1
if (-not $MariaDbRoot -or -not (Test-Path (Join-Path $MariaDbRoot.FullName "bin\mariadbd.exe"))) {
    throw "The MariaDB package does not have the expected layout (bin\mariadbd.exe was not found)."
}

# Keep what the server needs; drop debug symbols, tests, headers and the sample data.
New-Item -ItemType Directory -Path $MariaDbDirectory -Force | Out-Null
$Skip = @("data", "mysql-test", "sql-bench", "include", "debug") | ForEach-Object { Join-Path $MariaDbRoot.FullName $_ }
& robocopy $MariaDbRoot.FullName $MariaDbDirectory /E /NFL /NDL /NJH /NJS /NP `
    /XD $Skip `
    /XF *.pdb *.lib *.cmake | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Could not copy the MariaDB files (robocopy exit code $LASTEXITCODE)." }
foreach ($Required in @("bin\mariadbd.exe", "bin\mariadb-install-db.exe")) {
    if (-not (Test-Path (Join-Path $MariaDbDirectory $Required))) {
        throw "The bundled MariaDB is missing $Required."
    }
}
Write-Host "Bundled MariaDB $MariaDbVersion ($([math]::Round((Get-ChildItem $MariaDbDirectory -Recurse -File | Measure-Object Length -Sum).Sum / 1MB)) MB)."

$Iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($Iscc) {
    $IsccPath = $Iscc.Source
} else {
    $Candidates = @(
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe"),
        (Join-Path ([Environment]::GetFolderPath("ProgramFilesX86")) "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )
    $IsccPath = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $IsccPath) {
    throw "Inno Setup 6 was not found. Install Inno Setup 6 and run this script again."
}

$InstallerOutput = Join-Path $OutputDirectory "installer"
New-Item -ItemType Directory -Path $InstallerOutput -Force | Out-Null
& $IsccPath "/DAppPayloadDir=$OutputDirectory" "/DMariaDbDir=$MariaDbDirectory" "/O$InstallerOutput" $InstallerScript
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup failed to create the installer."
}

Write-Host ""
Write-Host "BaseSentinel server installer created:"
Write-Host (Join-Path $InstallerOutput "BaseSentinel-Server-Setup.exe")
