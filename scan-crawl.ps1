$ErrorActionPreference = "Continue"

$ScriptDir = $PSScriptRoot
$VenvPython = Join-Path $ScriptDir ".venv\Scripts\python.exe"
$StartScript = Join-Path $ScriptDir "start.py"

if (Test-Path -LiteralPath $VenvPython) {
    & $VenvPython $StartScript @args
    exit $LASTEXITCODE
}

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
            & $cmd.Source @prefix $StartScript @args
            exit $LASTEXITCODE
        }
    } catch {
        continue
    }
}

[Console]::Error.WriteLine("Error: Python 3.10+ was not found. Run 'powershell -ExecutionPolicy Bypass -File .\install.ps1' first.")
exit 1
