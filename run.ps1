<# 
Intune Log Bot - PowerShell launcher
Usage:
  .\run.ps1 run -o C:\Temp\intune-bundle --zip
  .\run.ps1 collect
  .\run.ps1 diagnose -i C:\Temp\intune-bundle
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PYTHONPATH = $ScriptDir + [System.IO.Path]::PathSeparator + ($env:PYTHONPATH)

$python = $null
foreach ($cmd in @("python", "python3", "py")) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) { $python = $cmd; break }
}
if (-not $python) {
    Write-Error "Python 3.9+ is required but was not found on PATH."
    exit 1
}

& $python -m intune_log_collector @Args
exit $LASTEXITCODE
