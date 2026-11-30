<#
==============================================================================
 1-Setup-Auditing.ps1   (RUN ONCE, as Administrator, on the file server)
==============================================================================
 Purpose:
   Makes sure Windows actually WRITES events 4663 (access/delete/edit) and
   4660 (deleted) to the Security log for the shared data folder, and stops
   the 5145 firehose that can fill the log with millions of events.

 After this runs once, the daily app (2-Send-FileActivityDigest.ps1) only
 READS the Security log. It never touches the folders again.

 What it does:
   1. Turns ON  "Audit File System"  (Success)  -> generates 4663 / 4660
   2. Turns OFF "Audit Detailed File Share"      -> stops the 5145 noise
   3. Adds an audit rule (SACL) on the watched folder for Everyone:
        Delete, Write, Read  (this is what makes 4663/4660 appear)
   4. Grows the Security event log so a full day of events survives
      until the 8:45 PM read.

 Tested on: Windows Server 2022 Standard (21H2, build 20348)
==============================================================================
#>

#--- CONFIG -------------------------------------------------------------------
# Folder(s) to audit. Example: the share \\FILESERVER\SharedData = D:\SharedData
$WatchedPaths = @(
    "D:\SharedData"
)

# How big to make the Security log (bytes). Keep this <= 256 MB: Get-WinEvent
# fails with "Not enough memory resources" on very large logs. 256 MB holds
# plenty of 4663/4660 for a small office once the 5145 noise is off.
$SecurityLogMaxBytes = 256MB
#-----------------------------------------------------------------------------

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Please run this script in an ELEVATED PowerShell (Run as Administrator)."
    }
}

Assert-Admin
Write-Host "== File-activity auditing setup ==" -ForegroundColor Cyan

# 1) Enable Audit File System (Success). This is the subcategory that emits 4663/4660.
Write-Host "[1/4] Enabling 'Audit File System' (Success)..." -ForegroundColor Yellow
auditpol /set /subcategory:"File System" /success:enable /failure:disable | Out-Null

# 2) Turn OFF the noisy Detailed File Share (5145). You do NOT need it.
Write-Host "[2/4] Disabling 'Audit Detailed File Share' (stops 5145 flood)..." -ForegroundColor Yellow
auditpol /set /subcategory:"Detailed File Share" /success:disable /failure:disable | Out-Null

# Show the resulting Object Access policy so the admin can confirm.
Write-Host "      Current Object Access policy:" -ForegroundColor DarkGray
auditpol /get /category:"Object Access"

# 3) Put an auditing entry (SACL) on each watched folder for Everyone.
#    We audit Delete, Write and Read for Success. Read = the 'copy' signal.
Write-Host "[3/4] Applying audit rules (SACL) on watched folders..." -ForegroundColor Yellow
$everyone = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::WorldSid, $null)

# Rights we want to see. Read gives 'copy' inference; Write = edits; Delete = deletes.
$rights = [System.Security.AccessControl.FileSystemRights]"Delete, DeleteSubdirectoriesAndFiles, WriteData, AppendData, ReadData"
$inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
$prop    = [System.Security.AccessControl.PropagationFlags]::None
$auditType = [System.Security.AccessControl.AuditFlags]::Success

foreach ($path in $WatchedPaths) {
    if (-not (Test-Path $path)) { Write-Warning "  Path not found, skipping: $path"; continue }
    $acl  = Get-Acl -Path $path -Audit
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
                $everyone, $rights, $inherit, $prop, $auditType)
    $acl.AddAuditRule($rule) | Out-Null
    Set-Acl -Path $path -AclObject $acl
    Write-Host "      Audit rule set on: $path" -ForegroundColor Green
}

# 4) Grow the Security log so a full day survives until the 8:45 PM read.
Write-Host "[4/4] Setting Security log max size to $([math]::Round($SecurityLogMaxBytes/1MB)) MB..." -ForegroundColor Yellow
wevtutil sl Security /ms:$SecurityLogMaxBytes
Write-Host "      Security log configuration:" -ForegroundColor DarkGray
wevtutil gl Security | Select-String "maxSize|retention|autoBackup"

Write-Host ""
Write-Host "DONE. From now on, deletes/edits/reads on the watched folder(s)" -ForegroundColor Cyan
Write-Host "will appear as events 4663 and 4660 in the Security log." -ForegroundColor Cyan
Write-Host ""
Write-Host "TEST IT: delete or edit a file inside a watched folder, then run:" -ForegroundColor Cyan
Write-Host '  Get-WinEvent -FilterHashtable @{LogName="Security";Id=4663,4660;StartTime=(Get-Date).Date} | Select-Object -First 5' -ForegroundColor White
