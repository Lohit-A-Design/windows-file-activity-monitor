<#
==============================================================================
 3-Register-DailyTask.ps1   (RUN ONCE, as Administrator, on the file server)
==============================================================================
 Creates a Scheduled Task that runs the daily digest at 8:45 PM every day,
 whether or not anyone is logged in.
==============================================================================
#>

#--- CONFIG -------------------------------------------------------------------
# Full path to the digest script AFTER you copy it onto the server.
$ScriptPath = "C:\FileAudit\2-Send-FileActivityDigest.ps1"
$RunTime    = "20:45"          # 8:45 PM
$TaskName   = "Daily File Activity Digest"
# Account to run under. SYSTEM can read the Security log and needs no password.
$RunAsUser  = "SYSTEM"
#-----------------------------------------------------------------------------

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ScriptPath)) {
    throw "Script not found at $ScriptPath - copy 2-Send-FileActivityDigest.ps1 there first."
}

$action  = New-ScheduledTaskAction -Execute "powershell.exe" `
             -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`""
$trigger = New-ScheduledTaskTrigger -Daily -At $RunTime
$principal = New-ScheduledTaskPrincipal -UserId $RunAsUser -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopOnIdleEnd `
             -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Scheduled task '$TaskName' created - runs daily at $RunTime as $RunAsUser." -ForegroundColor Green
Write-Host "Test it now with:" -ForegroundColor Cyan
Write-Host "  Start-ScheduledTask -TaskName '$TaskName'" -ForegroundColor White
