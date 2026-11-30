<#
==============================================================================
 2-Send-FileActivityDigest.ps1     (THE DAILY APP - runs 8:45 PM)
==============================================================================
 Reads events 4663 and 4660 from the Security log for the current day,
 works out WHO did WHAT to WHICH file and WHEN, and emails one tidy
 summary via Gmail. It only READS the event log - nothing else.

 Categories in the email:
   * Deletions   - files/folders deleted            (4660 + 4663 DELETE)
   * Edits       - files modified / saved           (4663 WriteData/Append)
   * Reads/Copy  - files read (bulk reads = copy signal)  (4663 ReadData)

 Windows cannot prove a "copy" - a copy looks like a read. So heavy reads
 by one user are flagged as a likely copy, but not guaranteed.

 Requires the one-time 1-Setup-Auditing.ps1 to have been run first.
==============================================================================
#>

#=============================== CONFIG =======================================
# ---- Gmail sending (use an APP PASSWORD, not the normal password) ----
# Create it at: Google Account > Security > 2-Step Verification > App passwords
$GmailUser        = "sender@example.com"             # the sending Gmail/Workspace address
$GmailAppPassword = "xxxxxxxxxxxxxxxx"                # 16-char app password (no spaces)
# Who receives the daily report. Add as many addresses as you need.
$MailTo           = @(
    "you@example.com",
    "it-admin@example.com"
)
$MailFromName     = "File Server Activity"
# Name shown in the email. Defaults to this computer's name.
$ServerLabel      = $env:COMPUTERNAME

# ---- Reporting window ----
# Only include activity during working hours. $StartTime = 9:00 AM today,
# $EndTime = now (the task runs ~8:45 PM, covering the full 9-8 workday).
# To change the start hour, edit the "9" below (24-hour clock).
$StartTime        = (Get-Date).Date.AddHours(9)
$EndTime          = Get-Date

# ---- Noise control ----
# Ignore machine accounts (end in $) and these system accounts.
$IgnoreAccounts   = @("SYSTEM","LOCAL SERVICE","NETWORK SERVICE","ANONYMOUS LOGON")
# Only report activity whose path contains one of these (leave empty for all).
$PathMustContain  = @("SharedData")
# A user reading more than this many distinct files = flagged as a likely copy.
$BulkReadThreshold = 25
# Show the individual Reads section (can be large). Deletes/Edits always shown.
$IncludeReadDetail = $false
#==============================================================================

$ErrorActionPreference = "Stop"
$today = (Get-Date).ToString("dd-MMM-yyyy")

# ---- Pull the events -------------------------------------------------------
# Safety cap so a single query never tries to load an unbounded set into memory.
# A small office won't approach this in one day; raise only if genuinely needed.
$MaxEventsToScan = 100000

$filter = @{ LogName = "Security"; Id = @(4663,4660); StartTime = $StartTime; EndTime = $EndTime }
$raw = @()
try {
    $raw = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEventsToScan -ErrorAction Stop
} catch {
    $msg = $_.Exception.Message
    if ($msg -match "No events were found") {
        # Quiet day - nothing matched. Not an error.
    }
    elseif ($msg -match "Not enough memory") {
        Write-Warning "The Security log is too large for Get-WinEvent to query."
        Write-Warning "Archive and clear it once (see README 'Fixing a bloated log'), then re-run."
        throw
    }
    else { throw }
}

# ---- Parse each event into a flat object -----------------------------------
function Get-EventData($evt) {
    $x = [xml]$evt.ToXml()
    $h = @{}
    foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    [pscustomobject]@{
        Time     = $evt.TimeCreated
        Id       = $evt.Id
        User     = $h['SubjectUserName']
        Domain   = $h['SubjectDomainName']
        Object   = $h['ObjectName']
        Handle   = $h['HandleId']
        Mask     = $h['AccessMask']
        AccessLs = $h['AccessList']
        Process  = $h['ProcessName']
    }
}

$parsed = foreach ($e in $raw) { Get-EventData $e }

# Drop system and machine ($) accounts.
$parsed = $parsed | Where-Object {
    $_.User -and
    ($_.User -notlike '*$') -and
    ($IgnoreAccounts -notcontains $_.User.ToUpper())
}

# Keep only in-scope paths.
if ($PathMustContain.Count -gt 0) {
    $parsed = $parsed | Where-Object {
        $obj = $_.Object
        if (-not $obj) { return $false }
        $keep = $false
        foreach ($frag in $PathMustContain) { if ($frag -and $obj -like "*$frag*") { $keep = $true } }
        $keep
    }
}

# ---- Classify each 4663 by the access requested ----------------------------
# AccessMask bits:  0x10000 = DELETE   0x2 = WriteData   0x4 = AppendData   0x1 = ReadData
function Test-Bit($maskHex, $bit) {
    if (-not $maskHex) { return $false }
    try { return ([Convert]::ToInt64($maskHex,16) -band $bit) -ne 0 } catch { return $false }
}

$deletes = New-Object System.Collections.Generic.List[object]
$edits   = New-Object System.Collections.Generic.List[object]
$reads   = New-Object System.Collections.Generic.List[object]

# Build a handle->object map from 4663 so 4660 (which has no path) can be named.
$handleMap = @{}
foreach ($p in ($parsed | Where-Object { $_.Id -eq 4663 -and $_.Object })) {
    if ($p.Handle) { $handleMap[$p.Handle] = $p.Object }
}

# Handles that were ACTUALLY deleted (from 4660). A real delete emits both a
# 4663 (DELETE access) and a 4660 for the same handle - we count it once, via
# the 4660, and skip the matching 4663 so deletions are not listed twice.
$deletedHandles = New-Object System.Collections.Generic.HashSet[string]
foreach ($p in ($parsed | Where-Object { $_.Id -eq 4660 -and $_.Handle })) {
    [void]$deletedHandles.Add($p.Handle)
}

foreach ($p in $parsed) {
    if ($p.Id -eq 4660) {
        $name = if ($p.Handle -and $handleMap.ContainsKey($p.Handle)) { $handleMap[$p.Handle] } else { "(name not captured)" }
        $deletes.Add([pscustomobject]@{ Time=$p.Time; User="$($p.Domain)\$($p.User)"; Object=$name; Action="DELETED" })
        continue
    }
    # 4663
    $who = "$($p.Domain)\$($p.User)"
    if (Test-Bit $p.Mask 0x10000) {
        # Skip if this handle already appears as a confirmed 4660 deletion.
        if ($p.Handle -and $deletedHandles.Contains($p.Handle)) { continue }
        $deletes.Add([pscustomobject]@{ Time=$p.Time; User=$who; Object=$p.Object; Action="Delete requested" })
    }
    elseif ((Test-Bit $p.Mask 0x2) -or (Test-Bit $p.Mask 0x4)) {
        $edits.Add([pscustomobject]@{ Time=$p.Time; User=$who; Object=$p.Object; Action="Edited/Saved" })
    }
    elseif (Test-Bit $p.Mask 0x1) {
        $reads.Add([pscustomobject]@{ Time=$p.Time; User=$who; Object=$p.Object; Action="Read" })
    }
}

# ---- Collapse repeats: one row per (user, file, action) with a count -------
function Group-Activity($list) {
    $list | Group-Object User, Object, Action | ForEach-Object {
        $g = $_.Group
        [pscustomobject]@{
            User   = $g[0].User
            File   = $g[0].Object
            Action = $g[0].Action
            Count  = $g.Count
            First  = ($g | Measure-Object Time -Minimum).Minimum
            Last   = ($g | Measure-Object Time -Maximum).Maximum
        }
    } | Sort-Object Last -Descending
}

$delRows  = @(Group-Activity $deletes)
$editRows = @(Group-Activity $edits)
$readRows = @(Group-Activity $reads)

# ---- Likely-copy detection: users who read many distinct files --------------
$bulkCopy = $readRows | Group-Object User | ForEach-Object {
    $files = ($_.Group | Select-Object -ExpandProperty File -Unique).Count
    if ($files -ge $BulkReadThreshold) {
        [pscustomobject]@{
            User      = $_.Name
            FilesRead = $files
            First     = ($_.Group | Measure-Object First -Minimum).Minimum
            Last      = ($_.Group | Measure-Object Last  -Maximum).Maximum
        }
    }
}
$bulkCopy = @($bulkCopy | Sort-Object FilesRead -Descending)

# ---- Build the HTML email --------------------------------------------------
function To-Table($rows, $cols) {
    if (-not $rows -or @($rows).Count -eq 0) { return "<p style='color:#777'>None.</p>" }
    ($rows | Select-Object $cols | ConvertTo-Html -Fragment) -replace '<table>',
        "<table style='border-collapse:collapse;font:13px Segoe UI,Arial;width:100%' border='1' cellpadding='6'>"
}

$style = "<style>th{background:#f2f2f2;text-align:left}td,th{border:1px solid #ddd}</style>"
$summary = "Deletions: <b>$($delRows.Count)</b> &nbsp;|&nbsp; Edits: <b>$($editRows.Count)</b> &nbsp;|&nbsp; Bulk-read alerts: <b>$($bulkCopy.Count)</b>"

$body = @"
<html><head>$style</head><body style="font:14px Segoe UI,Arial;color:#222">
<h2>File Server Activity - $today</h2>
<p>$summary<br><span style="color:#777">Window: $($StartTime.ToString('HH:mm')) - $($EndTime.ToString('HH:mm')) &nbsp; Server: $ServerLabel</span></p>

<h3 style="color:#b00">Deletions</h3>
$(To-Table $delRows 'Last','User','File','Action','Count')

<h3 style="color:#c60">Likely copy (bulk reads by one user)</h3>
$(To-Table $bulkCopy 'User','FilesRead','First','Last')

<h3 style="color:#06c">Edits / Saves</h3>
$(To-Table $editRows 'Last','User','File','Count')

$(if ($IncludeReadDetail) { "<h3>Reads (detail)</h3>" + (To-Table $readRows 'Last','User','File','Count') })

<p style="color:#999;font-size:12px;margin-top:24px">
Note: Windows records a copy as a <i>read</i>, so 'Likely copy' is inferred from
heavy read activity and is not a guaranteed copy event. Deletions and edits are exact.
Generated automatically from Security event log IDs 4663 &amp; 4660.
</p>
</body></html>
"@

# ---- Send via Gmail --------------------------------------------------------
$secure = ConvertTo-SecureString $GmailAppPassword -AsPlainText -Force
$cred   = New-Object System.Management.Automation.PSCredential($GmailUser, $secure)
$subject = "[$ServerLabel] File activity $today - $($delRows.Count) deletes, $($editRows.Count) edits, $($bulkCopy.Count) copy-alerts"

Send-MailMessage -From "$MailFromName <$GmailUser>" -To $MailTo -Subject $subject `
    -Body $body -BodyAsHtml -SmtpServer "smtp.gmail.com" -Port 587 -UseSsl -Credential $cred

Write-Host "Digest emailed for $today. Deletes=$($delRows.Count) Edits=$($editRows.Count) CopyAlerts=$($bulkCopy.Count)" -ForegroundColor Green
