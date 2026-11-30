<#
==============================================================================
 0-Fix-Bloated-Log.ps1   (RUN ONCE, as Administrator, if you hit the
                          "Not enough memory resources" error)
==============================================================================
 Why: Get-WinEvent cannot query a Security log that has grown huge (one real
 deployment had ~10.5 million old events). This script safely ARCHIVES the current Security
 log to a .evtx file, CLEARS it, and sets a sane 256 MB max size so queries
 stay fast. Nothing is lost - the old log is saved to disk first.

 Run 1-Setup-Auditing.ps1 BEFORE this (so the 5145 noise is already off and
 doesn't immediately refill the log).
==============================================================================
#>

#--- CONFIG -------------------------------------------------------------------
$BackupFolder        = "C:\FileAudit\log-archive"   # where the old log is saved
$SecurityLogMaxBytes = 256MB
#-----------------------------------------------------------------------------

$ErrorActionPreference = "Stop"

# Must be admin
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this in an ELEVATED PowerShell (Run as Administrator)."
}

if (-not (Test-Path $BackupFolder)) { New-Item -ItemType Directory -Path $BackupFolder | Out-Null }

$stamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$backup = Join-Path $BackupFolder "Security_$stamp.evtx"

Write-Host "[1/3] Archiving current Security log to:" -ForegroundColor Yellow
Write-Host "      $backup"
wevtutil epl Security "$backup"
Write-Host "      Archived." -ForegroundColor Green

Write-Host "[2/3] Clearing the Security log..." -ForegroundColor Yellow
wevtutil cl Security
Write-Host "      Cleared. It will now refill only with the events we want (4663/4660)." -ForegroundColor Green

Write-Host "[3/3] Setting Security log max size to $([math]::Round($SecurityLogMaxBytes/1MB)) MB..." -ForegroundColor Yellow
wevtutil sl Security /ms:$SecurityLogMaxBytes
Write-Host "      Done." -ForegroundColor Green

Write-Host ""
Write-Host "Fixed. Now generate a test event (edit/delete a file in the watched folder)" -ForegroundColor Cyan
Write-Host "and run:  .\2-Send-FileActivityDigest.ps1" -ForegroundColor White
