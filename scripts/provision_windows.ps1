# LotAGuard — Clean Windows 11 / Windows Server 2025 Provisioning Script
# Installs Sysmon64 with LotAGuard telemetry config and official Node.js @modelcontextprotocol servers.
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$WorkDir = Join-Path $env:TEMP "lotaguard_setup"
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

Write-Host "[1/2] Configuring Sysmon64 kernel telemetry..."
$SysmonXml = Join-Path $RepoRoot "rules\sysmon_lotaguard.xml"
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    curl.exe -fsSL "https://download.sysinternals.com/files/Sysmon.zip" -o "$WorkDir\Sysmon.zip"
    Expand-Archive "$WorkDir\Sysmon.zip" -DestinationPath "$WorkDir\Sysmon" -Force
    & "$WorkDir\Sysmon\Sysmon64.exe" -accepteula -i $SysmonXml
} else {
    Write-Host "  Sysmon64 service already active."
}

Write-Host "[2/2] Installing official @modelcontextprotocol servers..."
Push-Location $RepoRoot
try {
    npm.cmd install --no-save @modelcontextprotocol/sdk @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory
} finally {
    Pop-Location
}

Write-Host "[DONE] Windows environment ready for LotAGuard!"
