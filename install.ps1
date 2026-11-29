[CmdletBinding()]
param(
    [switch]$WithActiveTools,
    [switch]$Help
)

$ErrorActionPreference = "Continue"

if ($Help) {
    Write-Host "Usage: powershell -ExecutionPolicy Bypass -File .\install.ps1 [-WithActiveTools]"
    Write-Host ""
    Write-Host "Creates an isolated Python virtual environment (.venv) and installs"
    Write-Host "core SCAN CRAWL dependencies for Windows PowerShell."
    Write-Host ""
    Write-Host "Options:"
    Write-Host "  -WithActiveTools  Report optional active-tool availability and install hints (nmap, sqlmap)."
    Write-Host "  -Help             Show this help message."
    exit 0
}

$ScriptDir = $PSScriptRoot
$VenvDir = Join-Path $ScriptDir ".venv"
$ReqFile = Join-Path $ScriptDir "requirements.txt"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "SCAN CRAWL -- Windows PowerShell Installer"
Write-Host "Project directory: $ScriptDir"

function Find-Python310Plus {
    $candidates = @(
        @{ Exe = "python"; PrefixArgs = @() },
        @{ Exe = "py"; PrefixArgs = @("-3") },
        @{ Exe = "python3"; PrefixArgs = @() }
    )
    foreach ($candidate in $candidates) {
        $cmd = Get-Command $candidate.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $global:LASTEXITCODE = 0
            $prefix = $candidate.PrefixArgs
            & $cmd.Source @prefix -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                return @{ Exe = $cmd.Source; PrefixArgs = $candidate.PrefixArgs }
            }
        } catch {
            continue
        }
    }
    return $null
}

$py = Find-Python310Plus
if (-not $py) {
    [Console]::Error.WriteLine("Error: Python 3.10 or newer was not found. Install from https://www.python.org/downloads/windows/ and ensure Python is on PATH.")
    exit 1
}

Write-Host "Using Python interpreter: $($py.Exe) $($py.PrefixArgs -join ' ')"

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host "Creating isolated Python virtual environment in '$VenvDir'..."
    $pyPrefix = $py.PrefixArgs
    & $py.Exe @pyPrefix -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        [Console]::Error.WriteLine("Error: Failed to create virtual environment in '$VenvDir'.")
        exit 1
    }
}

Write-Host "Installing core Python dependencies from requirements.txt into .venv..."
& $VenvPython -m pip install --disable-pip-version-check --upgrade pip
if ($LASTEXITCODE -ne 0) {
    Write-Host "Warning: Could not upgrade pip; continuing with existing pip version."
}
& $VenvPython -m pip install --disable-pip-version-check -r $ReqFile
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine("Error: Failed to install Python dependencies from '$ReqFile'.")
    exit 1
}

Write-Host ""
if ($WithActiveTools) {
    Write-Host "Optional active-check tool status:"
    $nmapCmd = Get-Command "nmap" -ErrorAction SilentlyContinue
    if ($nmapCmd) {
        Write-Host "  - nmap: available ($($nmapCmd.Source))"
    } else {
        Write-Host "  - nmap: not found (install via 'winget install Insecure.Nmap' or 'choco install nmap'; Python socket fallback is built in)"
    }
    $sqlmapCmd = Get-Command "sqlmap" -ErrorAction SilentlyContinue
    if ($sqlmapCmd) {
        Write-Host "  - sqlmap: available ($($sqlmapCmd.Source))"
    } else {
        Write-Host "  - sqlmap: not found (install via 'choco install sqlmap' only if needed for authorized --active checks)"
    }
} else {
    Write-Host "Active checks are disabled by default. Core passive checks require only Python 3.10+ and requirements.txt."
    Write-Host "Pass -WithActiveTools to inspect optional nmap/sqlmap availability."
}
Write-Host "Note: Dirb is intentionally not used; --active runs a bounded same-origin built-in path check."
Write-Host ""
Write-Host "Installation complete!"
Write-Host "Launch interactive: powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1"
Write-Host "Check environment:  powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1 --check-env"
Write-Host "Direct CLI scan:    powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1 https://your-authorized-host.example --authorized"
Write-Host "Note: Avoid globally disabling Windows execution policy; use per-process '-ExecutionPolicy Bypass' or 'Set-ExecutionPolicy -Scope CurrentUser RemoteSigned' if preferred."
exit 0
