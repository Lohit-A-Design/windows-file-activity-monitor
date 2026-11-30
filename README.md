# Windows File Activity Monitor

A lightweight PowerShell tool that emails a **daily summary of who deleted, edited, or bulk-copied files** on a Windows file server.

No agents to install, no licences, no database. It uses the auditing that is already built into Windows and sends one clear HTML email every evening.

![Sample daily email](docs/sample-email.png)

*A real report (names redacted). One user read 3,405 files in 30 minutes, which the tool flagged as a likely copy.*

---

## Features

- **Deletions**: who deleted which file or folder, and when. Exact.
- **Edits / saves**: who changed which file. Exact.
- **Likely copy alerts**: flags any user who reads an unusually large number of files in one day (default 25+).
- **One email a day**: a tidy HTML report with a one-line summary in the subject, sent at 8:45 PM.
- **Multiple recipients**: send the report to the owner, the IT admin, or anyone else.
- **Low noise**: ignores system and machine accounts, collapses repeated events into one row with a count, and limits the report to the folders you care about.
- **Read-only at runtime**: the daily script only reads the Security event log. It never touches your files.
- **Fixes a common problem**: includes a script to archive and reset a bloated Security log that makes Windows queries fail.

## How it works

```
 Users on the network                 File server
 ───────────────────                 ───────────────────────────────────────────
 open / edit / delete  ──►  D:\SharedData  (audit rule: Delete, Write, Read)
                                   │
                                   ▼
                        Windows Security log
                        Event 4663 (access) / 4660 (deleted)
                                   │
                    8:45 PM  Scheduled Task (runs as SYSTEM)
                                   │
                                   ▼
                     2-Send-FileActivityDigest.ps1
                     • reads today's 4663 / 4660 events
                     • works out who did what to which file
                     • groups repeats, flags bulk reads
                                   │
                                   ▼
                       HTML email via Gmail SMTP  ──►  your inbox
```

1. **Setup (once)** turns on Windows "Audit File System", turns off the noisy "Detailed File Share" events (5145), and puts an audit rule on the watched folder.
2. From then on, Windows writes event **4663** whenever someone reads, writes, or deletes a file there, and **4660** when an object is actually deleted.
3. **Every evening** a scheduled task reads the day's events, decodes the access mask (Delete / WriteData / AppendData / ReadData), matches 4660 deletions back to file names, removes duplicates, and emails the result.

## Files

| File | When to run | What it does |
|---|---|---|
| [`scripts/1-Setup-Auditing.ps1`](scripts/1-Setup-Auditing.ps1) | Once, as Administrator | Enables file auditing, stops the 5145 flood, adds the folder audit rule, sets the Security log to 256 MB. |
| [`scripts/0-Fix-Bloated-Log.ps1`](scripts/0-Fix-Bloated-Log.ps1) | Once, only if needed | Archives and clears an oversized Security log (fixes "Not enough memory resources"). |
| [`scripts/2-Send-FileActivityDigest.ps1`](scripts/2-Send-FileActivityDigest.ps1) | Daily, by the scheduled task | Reads the log and emails the digest. |
| [`scripts/3-Register-DailyTask.ps1`](scripts/3-Register-DailyTask.ps1) | Once, as Administrator | Creates the 8:45 PM daily scheduled task. |

## Requirements

- Windows Server 2016 or later (tested on Windows Server 2022 Standard). Windows 10/11 Pro also works.
- PowerShell 5.1 (built into Windows).
- Administrator rights for the one-time setup.
- A Gmail or Google Workspace account with an **App Password** to send the email.

## Setup

### 1. Create a Gmail App Password

Google does not allow your normal password for SMTP.

1. Sign in to the Google account that will **send** the report. A dedicated account such as `alerts@yourcompany.com` is best.
2. Go to **Google Account → Security → 2-Step Verification** and turn it on.
3. Open **Security → App passwords**, create one called "File Server", and copy the 16-character code.

### 2. Copy the scripts to the server

Download this repository and copy everything in `scripts/` to `C:\FileAudit\` on the file server.

### 3. Run the one-time auditing setup

Open the file `1-Setup-Auditing.ps1` and set the folder(s) you want to watch:

```powershell
$WatchedPaths = @(
    "D:\SharedData"
)
```

Then open **PowerShell as Administrator** and run:

```powershell
cd C:\FileAudit
.\1-Setup-Auditing.ps1
```

**Check that it works:** edit or delete a test file inside the watched folder, then run:

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security";Id=4663,4660;StartTime=(Get-Date).Date} |
    Select-Object -First 5 TimeCreated, Id
```

If you see rows, auditing is live.

### 4. Configure the email

Edit the CONFIG block at the top of `2-Send-FileActivityDigest.ps1`:

```powershell
$GmailUser        = "sender@example.com"     # the sending account
$GmailAppPassword = "xxxxxxxxxxxxxxxx"       # the 16-character app password, no spaces
$MailTo           = @(
    "you@example.com",
    "it-admin@example.com"
)
$PathMustContain  = @("SharedData")          # only report paths containing this
```

Optional settings in the same block:

| Setting | Default | Meaning |
|---|---|---|
| `$StartTime` | 9:00 AM today | Start of the reporting window. |
| `$BulkReadThreshold` | `25` | Distinct files one user must read to trigger a "likely copy" alert. |
| `$IncludeReadDetail` | `$false` | Also list every individual read (can be long). |
| `$IgnoreAccounts` | SYSTEM and service accounts | Accounts left out of the report. |
| `$ServerLabel` | Computer name | Name shown in the email subject and body. |

Send a test email:

```powershell
.\2-Send-FileActivityDigest.ps1
```

### 5. Schedule it

```powershell
.\3-Register-DailyTask.ps1
Start-ScheduledTask -TaskName "Daily File Activity Digest"   # run once now to confirm
```

You will now get one email every evening at 8:45 PM.

## Fixing "Not enough memory resources"

If the digest fails with **"Not enough memory resources are available to complete this operation"**, the Security log has grown too large for `Get-WinEvent` to query. This often happens when "Detailed File Share" auditing has been filling it with millions of 5145 events.

1. Run `1-Setup-Auditing.ps1` first so the 5145 noise is switched off.
2. As Administrator, run:

   ```powershell
   .\0-Fix-Bloated-Log.ps1
   ```

   This saves the current log to `C:\FileAudit\log-archive\` (nothing is lost), clears it, and caps it at 256 MB.
3. Run `.\2-Send-FileActivityDigest.ps1` again.

Keep the Security log at **256 MB or less**. `Get-WinEvent` becomes unreliable on very large logs.

## Security notes

- The app password is stored in plain text in the script. Lock the folder so only admins and SYSTEM can read it:

  ```powershell
  icacls C:\FileAudit /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
  ```

- Use a dedicated sender account, so a leaked app password cannot reach anything important.
- **Never commit your real app password.** Keep the placeholder in any copy you share.
- The scheduled task runs as SYSTEM, which can read the Security log without a stored Windows password.

## Limits

- **"Copy" is an estimate.** Windows records a copy as a read, so the tool infers copying from a high number of reads. It cannot prove a copy, and it cannot see files copied to USB. That needs a paid endpoint agent.
- **Deletes and edits are exact.** They come straight from Windows audit events.
- **Server-side only.** Activity is caught whether files are opened over the network share or on the server itself, but only for folders on the server that has the audit rule.
- **One day of log space.** If the 256 MB Security log fills before 8:45 PM on a very busy server, the oldest events are lost. Raise `$SecurityLogMaxBytes`, or run the digest more often.
- **Gmail SMTP.** It uses `Send-MailMessage` with Gmail. Other SMTP servers work by changing the server and port in the script.
- **Moved folders.** If the watched folder is recreated or moved, run `1-Setup-Auditing.ps1` again so the audit rule follows it.

## License

[MIT](LICENSE)
