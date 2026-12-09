# Runs run-all.sh (build, unit tests, both end-to-end modes) from PowerShell, through Git Bash.
# Usage:  .\run-all.ps1                 everything
#         .\run-all.ps1 --no-unit       (any option of run-all.sh is passed through; see .\run-all.ps1 --help)
$ErrorActionPreference = 'Stop'
$bash = @("$env:ProgramFiles\Git\bin\bash.exe", "${env:ProgramFiles(x86)}\Git\bin\bash.exe", "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $bash) { Write-Error 'Git Bash not found. Install Git for Windows, or run ./run-all.sh from a Git Bash window.' }
& $bash (Join-Path $PSScriptRoot 'run-all.sh') @args
exit $LASTEXITCODE
