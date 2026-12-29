<#
.SYNOPSIS
  Install CyberSnipe into NATIVE Windows Hermes (PowerShell, no WSL2).

.DESCRIPTION
  IMPORTANT SECURITY LIMITATION (read before using):
  Native Windows cannot run Linux Bubblewrap (`bwrap --unshare-all`) or Unix-socket mount
  isolation (`scope_proxy.py`). This installer configures the 5 worker profiles with
  `terminal.backend: local` (NO network sandbox) and does NOT start scope proxies.

  Use this mode ONLY for:
    * Source-only / offline review, local tests, and supervised research on Windows PowerShell.
  For full unattended autonomous hunting with hard network isolation, use WSL2 instead:
    .\windows\Install-Windows.ps1 -Apply

  Default is a DRY RUN (writes nothing). Pass -Apply to install.

.EXAMPLE
  .\windows\Install-NativeWindows.ps1
  .\windows\Install-NativeWindows.ps1 -Apply
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$Workspace = (Join-Path $env:USERPROFILE "bounty-workspace"),
    [string]$HermesRoot = (Join-Path $env:USERPROFILE ".hermes"),
    [string]$Deliver = "local",
    [switch]$SkipCron
)

$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Fail([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

function Invoke-Hermes {
    & hermes @args
    if ($LASTEXITCODE -ne 0) { Fail "Hermes exited with code $LASTEXITCODE." }
}

Write-Host "=================================================================" -ForegroundColor Yellow
Write-Host " NATIVE WINDOWS MODE (NO BUBBLEWRAP NETWORK SANDBOX)" -ForegroundColor Yellow
Write-Host " Bubblewrap and Unix-socket scope proxies require Linux or WSL2." -ForegroundColor Yellow
Write-Host " Use .\windows\Install-Windows.ps1 for full sandboxed automation." -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Yellow
Write-Host ""

if ($Apply) {
    Write-Host "APPLY: workspace=$Workspace, hermes_root=$HermesRoot, deliver=$Deliver" -ForegroundColor Cyan
} else {
    Write-Host "DRY RUN (no changes; pass -Apply to install)" -ForegroundColor Cyan
    Write-Host "Target: workspace=$Workspace, hermes_root=$HermesRoot, deliver=$Deliver"
}

# Prerequisite checks
$pyCmd = Get-Command python, py -ErrorAction SilentlyContinue | Select-Object -First 1
if ($pyCmd) { Write-Host "ok: python -> $($pyCmd.Source)" }
else {
    if ($Apply) { Fail "Python 3 not found in PATH." }
    else { Write-Host "MISSING: python3" -ForegroundColor Yellow }
}

$hermesCmd = Get-Command hermes -ErrorAction SilentlyContinue
if ($hermesCmd) { Write-Host "ok: hermes -> $($hermesCmd.Source)" }
else {
    $msg = "hermes CLI not found. Install native Windows Hermes first: iex (irm https://hermes-agent.nousresearch.com/install.ps1)"
    if ($Apply) { Fail $msg } else { Write-Host "MISSING: $msg" -ForegroundColor Yellow }
}

# 1. Workspace setup
$wsNorm = $Workspace.Replace('\', '/')
if ($Apply) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Workspace "cases"), (Join-Path $Workspace "state") | Out-Null
    if ((Resolve-Path $Repo).Path -ne (Resolve-Path $Workspace).Path) {
        Copy-Item -Path (Join-Path $Repo "*.py"), (Join-Path $Repo "*.md") -Destination $Workspace -Force
        foreach ($d in @("scripts", "tests", "ops")) {
            $srcDir = Join-Path $Repo $d
            if (Test-Path $srcDir) {
                $dstDir = Join-Path $Workspace $d
                New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
                Get-ChildItem -LiteralPath $srcDir -Force |
                    Copy-Item -Destination $dstDir -Recurse -Force
            }
        }
        Write-Host "DO:    copied pipeline code into $Workspace"
    }
} else {
    Write-Host "WOULD: create $Workspace\{cases,state}, update pipeline files and keep extra local files"
}

# 2. Profiles (native Windows uses terminal.backend: local without bwrap-sandbox)
$profiles = @("crew", "bounty", "bounty-scout", "bounty-researcher", "bounty-reviewer", "bounty-submitter")
foreach ($p in $profiles) {
    $src = Join-Path $Repo "profiles\$p"
    $dst = Join-Path $HermesRoot "profiles\$p"
    if (-not (Test-Path $src)) { continue }
    if ($Apply) {
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        $cfgSrc = Join-Path $src "config.yaml"
        if (Test-Path $cfgSrc) {
            $cfgText = (Get-Content -Raw -Encoding UTF8 $cfgSrc).Replace("__BOUNTY_WORKSPACE__", $wsNorm)
            # Native Windows cannot load Linux bwrap-sandbox; fall back cleanly to local backend
            $cfgText = $cfgText -replace "backend:\s*bwrap_sandbox", "backend: local"
            $cfgText = $cfgText -replace "(?m)^\s*-\s*bwrap-sandbox\r?\n", ""
            $cfgDst = Join-Path $dst "config.yaml"
            if (Test-Path $cfgDst) {
                Set-Content -Encoding UTF8 -Path (Join-Path $dst "config.yaml.template") -Value $cfgText
                Write-Host "keep:  $cfgDst (already exists; wrote config.yaml.template)"
            } else {
                Set-Content -Encoding UTF8 -Path $cfgDst -Value $cfgText
                Write-Host "DO:    write $cfgDst (native Windows local backend)"
            }
        }
        $soulSrc = Join-Path $src "SOUL.md"
        if (Test-Path $soulSrc) { Copy-Item -Force $soulSrc (Join-Path $dst "SOUL.md") }
        $skillsSrc = Join-Path $src "skills"
        if (Test-Path $skillsSrc) {
            $skillsDst = Join-Path $dst "skills"
            New-Item -ItemType Directory -Force -Path $skillsDst | Out-Null
            Copy-Item -Recurse -Force (Join-Path $skillsSrc "*") $skillsDst
        }
    } else {
        Write-Host "WOULD: install profile $p -> $dst (terminal.backend: local)"
    }
}

# 3. Sync cron scripts into crew\scripts
$crewScripts = Join-Path $HermesRoot "profiles\crew\scripts"
if ($Apply) {
    New-Item -ItemType Directory -Force -Path $crewScripts | Out-Null
    foreach ($f in @("bounty_scout_tick.py", "bounty_hourly_review.py", "dispatch_with_scopes.py", "bounty_progress_watch.py")) {
        Copy-Item -Force (Join-Path $Workspace $f) (Join-Path $crewScripts $f)
    }
    Copy-Item -Force (Join-Path $Workspace "scripts\*.py") $crewScripts
    Write-Host "DO:    synced all pipeline scripts -> $crewScripts"
} else {
    Write-Host "WOULD: sync root + scripts\*.py -> $crewScripts"
}

# 4. Kanban board
if ($Apply) {
    Invoke-Hermes kanban init | Out-Null
    $boards = (Invoke-Hermes kanban boards) -join "`n"
    if ($boards -notmatch "(?m)(^|\s)bug-bounty(\s|$)") {
        Invoke-Hermes kanban boards create bug-bounty | Out-Null
        Write-Host "DO:    created kanban board bug-bounty"
    } else {
        Write-Host "have:  kanban board bug-bounty"
    }
} else {
    Write-Host "WOULD: hermes kanban init && hermes kanban boards create bug-bounty"
}

# 5. Crew cron jobs (created PAUSED)
if (-not $SkipCron) {
    $jobs = @(
        @("bounty-scout-hourly",   "0 * * * *",     "bounty_scout_tick.py"),
        @("bounty-progress-watch", "*/5 * * * *",   "bounty_progress_watch.py"),
        @("bounty-hourly-review",  "5 * * * *",     "bounty_hourly_review.py"),
        @("bounty-phone-status",   "30 * * * *",    "bounty_phone_status.py"),
        @("bounty-scope-provision","*/2 * * * *",   "provision_scopes.py"),
        @("bounty-finding-alert",  "*/30 * * * *",  "finding_alert.py"),
        @("bounty-fixbypass-miner","15 6,18 * * *", "miner_tick.py"),
        @("bounty-exposure-scan",  "40 */4 * * *",  "exposure_tick.py"),
        @("bounty-discovery-sweep","20 6,18 * * *", "discovery_pass.py")
    )
    $existing = ""
    if ($Apply) { $existing = (Invoke-Hermes -p crew cron list) -join "`n" }
    foreach ($j in $jobs) {
        $name = $j[0]; $sched = $j[1]; $script = $j[2]
        if (-not $Apply) {
            Write-Host "WOULD: hermes -p crew cron create `"$sched`" --script $script --no-agent --name $name --deliver $Deliver --paused"
            continue
        }
        if ($existing -match "(?m)^\s*Name:\s+$([regex]::Escape($name))\s*$") {
            Write-Host "have:  cron job $name (left as is)"
            continue
        }
        Invoke-Hermes -p crew cron create $sched --script $script --no-agent --name $name --deliver $Deliver --paused | Out-Null
        Write-Host "DO:    created paused cron job $name ($sched -> $script)"
    }
}

Write-Host ""
Write-Host "Next steps (native Windows PowerShell):" -ForegroundColor Green
Write-Host "  1. Authenticate your model provider: hermes auth status"
Write-Host "  2. Pick models per profile:          hermes -p bounty-scout model  (repeat for crew, bounty, bounty-researcher, bounty-reviewer)"
Write-Host "  3. Run standalone offline tests:     cd `"$Workspace`"; python -m unittest discover -s tests -p `"test_scope_guard.py`""
Write-Host "  4. Start host gateway (foreground):  hermes gateway run"
Write-Host "  Reminder: Native Windows runs without Bubblewrap network isolation; use WSL2 for unattended autonomous hunting."
