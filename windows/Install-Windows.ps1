<#
.SYNOPSIS
  Install CyberSnipe from Windows PowerShell into WSL2 Ubuntu (full Bubblewrap + scope-proxy isolation).

.DESCRIPTION
  Why WSL2 from PowerShell?
  This pipeline's network boundary relies on Linux Bubblewrap (`bwrap --unshare-all`) and a Unix-socket
  egress proxy (`proxy.sock`). Native Windows cannot run `bwrap`. This script lets you stay in Windows
  PowerShell while installing the pipeline onto WSL2's Linux ext4 filesystem (never `/mnt/c`) with full
  isolation intact.

  Default is a DRY RUN (changes nothing). Pass -Apply to install.
  For native Windows Hermes WITHOUT WSL2 (source-only, no Bubblewrap network sandbox), see
  .\windows\Install-NativeWindows.ps1 instead.

.EXAMPLE
  .\windows\Install-Windows.ps1
  .\windows\Install-Windows.ps1 -Apply
  .\windows\Install-Windows.ps1 -Apply -Distro Ubuntu-24.04 -Deliver local
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$Distro = "",
    [string]$Workspace = "~/bounty-workspace",
    [string]$Deliver = "local"
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Fail "wsl.exe was not found. Install WSL2 first in an elevated PowerShell: wsl --install -d Ubuntu-24.04"
}

$distroArgs = @()
if ($Distro) { $distroArgs = @("-d", $Distro) }

# Verify WSL distro responds
& wsl.exe @distroArgs -- true 2>$null
if ($LASTEXITCODE -ne 0) {
    Fail "Could not start WSL distro. Run 'wsl -l -v' or install Ubuntu: wsl --install -d Ubuntu-24.04"
}

$repoWin = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$repoWsl = & wsl.exe @distroArgs --exec wslpath -a $repoWin
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($repoWsl)) {
    Fail "Failed to translate Windows path '$repoWin' into a WSL path."
}
$repoWsl = $repoWsl.Trim()

Write-Host "=== Mode ===" -ForegroundColor Cyan
if ($Apply) {
    Write-Host "APPLY: installing from $repoWsl -> WSL:$Workspace (deliver=$Deliver)"
} else {
    Write-Host "DRY RUN: previewing WSL install from $repoWsl -> WSL:$Workspace (pass -Apply to install)"
}

# Check systemd inside WSL
$pid1 = & wsl.exe @distroArgs -- ps -p 1 -o comm=
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($pid1)) {
    Fail "Could not determine the WSL init process."
}
$pid1 = $pid1.Trim()
if ($pid1 -ne "systemd") {
    Write-Host "WARN: WSL PID 1 is '$pid1', not 'systemd'." -ForegroundColor Yellow
    Write-Host "      Enable systemd by adding [boot] / systemd=true to /etc/wsl.conf, then run 'wsl --shutdown'." -ForegroundColor Yellow
} else {
    Write-Host "ok: WSL systemd is active" -ForegroundColor Green
}

# Keep the checkout on Windows. The installer merges pipeline files into the
# Linux workspace and normalizes shell scripts without replacing local config.
$mode = if ($Apply) { "--apply" } else { "--dry-run" }
$installCmd = @'
set -euo pipefail
cd -- "$1"
workspace=$2
if [[ $workspace == '~/'* ]]; then workspace="$HOME/${workspace:2}"; fi
if [[ $workspace != /* || $workspace == /mnt/* ]]; then
    echo 'Choose an absolute Linux workspace or a path under ~/.' >&2
    exit 2
fi
export BOUNTY_WORKSPACE="$workspace"
sed 's/\r$//' install.sh | bash -s -- "$4" --deliver "$3"
'@

# Legacy PowerShell strips unescaped embedded quotes in native arguments.
if ($PSVersionTable.PSVersion -lt [version]'7.3' -or $PSNativeCommandArgumentPassing -eq 'Legacy') {
    $installCmd = $installCmd.Replace('"', '\"')
}
& wsl.exe @distroArgs --exec bash -c ($installCmd -replace "`r", "") -- $repoWsl $Workspace $Deliver $mode
if ($LASTEXITCODE -ne 0) {
    Fail "WSL install.sh exited with code $LASTEXITCODE. Check prerequisites above (bubblewrap, git, python3, hermes)."
}

if (-not $Apply) { exit 0 }
Write-Host ""
Write-Host "Installed into WSL:$Workspace." -ForegroundColor Green
Write-Host "Day-to-day PowerShell controls: .\windows\Bounty-WSL.ps1 -Action Status | Start | Test | Stop"
