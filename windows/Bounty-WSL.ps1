<#
.SYNOPSIS
  Manage the WSL2-hosted CyberSnipe directly from Windows PowerShell.

.EXAMPLE
  .\windows\Bounty-WSL.ps1 -Action Status
  .\windows\Bounty-WSL.ps1 -Action Start
  .\windows\Bounty-WSL.ps1 -Action Test
  .\windows\Bounty-WSL.ps1 -Action Board
  .\windows\Bounty-WSL.ps1 -Action Cron
  .\windows\Bounty-WSL.ps1 -Action Stop
#>
[CmdletBinding()]
param(
    [ValidateSet("Status", "Start", "Stop", "Test", "Sync", "Cron", "Board", "ResumeCore")]
    [string]$Action = "Status",
    [string]$Distro = "",
    [string]$Workspace = "~/bounty-workspace",
    [switch]$WithOpenCodeShim
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: wsl.exe was not found." -ForegroundColor Red
    exit 1
}

$distroArgs = @()
if ($Distro) { $distroArgs = @("-d", $Distro) }

function Invoke-Wsl([string]$Cmd) {
    $setup = @'
set -e
export PATH="$HOME/.local/bin:$PATH"
workspace=$1
if [[ $workspace == '~/'* ]]; then workspace="$HOME/${workspace:2}"; fi
'@
    $script = ($setup + "`n" + $Cmd) -replace "`r", ""
    if ($PSVersionTable.PSVersion -lt [version]'7.3' -or $PSNativeCommandArgumentPassing -eq 'Legacy') {
        $script = $script.Replace('"', '\"')
    }
    & wsl.exe @distroArgs --exec bash -lc $script -- $Workspace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

switch ($Action) {
    "Status" {
        Invoke-Wsl @"
echo '=== Proxies ==='
systemctl --user is-active hermes-scope-proxy.service hermes-researcher-proxy.service opencode-go-shim.service || true
echo '=== Host Gateway ==='
hermes gateway status || true
echo '=== Crew Cron ==='
hermes -p crew cron status || true
echo '=== Kanban Board ==='
hermes kanban --board bug-bounty stats || true
"@
    }
    "Start" {
        $units = "hermes-scope-proxy.service hermes-researcher-proxy.service"
        if ($WithOpenCodeShim) { $units += " opencode-go-shim.service" }
        Invoke-Wsl @"
systemctl --user daemon-reload
systemctl --user enable --now $units
hermes gateway install
hermes gateway status
"@
    }
    "Stop" {
        Invoke-Wsl @'
status=0
hermes gateway stop || status=$?
systemctl --user stop hermes-scope-proxy.service hermes-researcher-proxy.service opencode-go-shim.service || status=$?
exit "$status"
'@
    }
    "Sync" {
        Invoke-Wsl 'cd -- "$workspace" && BOUNTY_WORKSPACE="$PWD" ./sync_profiles.sh'
    }
    "Test" {
        Invoke-Wsl @"
cd -- "`$workspace"
PY=`$(find "`${HERMES_ROOT:-`$HOME/.hermes}/installs" -maxdepth 4 -path '*/venv/bin/python3' 2>/dev/null | head -n 1 || true)
PY=`${PY:-python3}
echo "Using Python: `$PY"
"`$PY" -m unittest discover -s tests -p 'test_*.py'
"@
    }
    "Cron" {
        Invoke-Wsl "hermes -p crew cron list"
    }
    "Board" {
        Invoke-Wsl "hermes kanban --board bug-bounty stats && hermes kanban --board bug-bounty list --status ready,running,blocked,triage"
    }
    "ResumeCore" {
        Invoke-Wsl @"
for j in bounty-scope-provision bounty-progress-watch bounty-scout-hourly bounty-hourly-review bounty-finding-alert; do
  hermes -p crew cron resume "`$j"
done
hermes -p crew cron list
"@
    }
}
