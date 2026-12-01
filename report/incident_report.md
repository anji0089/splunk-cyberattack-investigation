# Incident Report: Finance Breach and Data Theft

| | |
|---|---|
| **Incident date** | 15 March 2024 |
| **Prepared by** | Anji Gajula |
| **Severity** | **Critical** (attacker gained administrator access and data left the company) |
| **Status** | Investigation complete; containment actions recommended |
| **Data reviewed** | 13 log sources, over 61,000 events (Windows, Linux, firewall, VPN, proxy, DNS, email, file server, USB) |

---

## 1. Summary

Between 01:00 and 04:41 on 15 March 2024, an outside attacker at address **203.0.113.50** broke into the company through three separate entry points, took over a finance computer and a Linux web server, created a hidden administrator account, and sent about **227 MB of data** to their own server. A customer database file was also emailed from the compromised account to an outside personal address. The company's firewall and email filter did not stop any of it.

Separately, at 22:00 the same day, an employee read 200 customer files and copied 50 files to a USB drive. This appears unrelated to the outside attack and needs its own review.

## 2. What was affected

| Asset | What happened |
|---|---|
| Account `rthompson` (Rachel Thompson, Finance Analyst) | Password guessed; used by the attacker |
| Computer `WIN-FIN-001` (finance) | Fully compromised: passwords stolen, antivirus disabled, malware installed |
| Server `LNX-WEB-001` (Linux web server) | `root` login obtained; malicious script run; remote-control job installed |
| VPN `VPN-CORP-001` | Attacker logged in for a 2-hour session |
| New account `hacker` | Created by the attacker with administrator rights |
| Finance data | About 227 MB sent to the attacker; `customer_data_export.zip` (about 15 MB) emailed out |
| Computer `10.10.2.103` | Attacker attempted to reach it; outcome not confirmed |

## 3. How the attack unfolded

### Phase 1: Getting in (01:00 - 02:37)

The attacker guessed passwords on three systems, all from `203.0.113.50`:

| Door | Failed guesses | When | Result |
|---|---|---|---|
| VPN | 50 | 01:00 - 01:49 | Logged in 02:10 |
| Linux server (SSH, `root`) | 300 | 01:30 - 01:44 | Logged in 02:05 |
| Finance PC (SMB) | 157 | 02:15 - 02:35 | Logged in 02:37 |

In total: **507 password guesses**. A pattern of many failures followed by one success is the signature of a successful brute-force attack.

### Phase 2: Taking control (03:05 - 03:45)

- Ran a script downloaded from the attacker's address.
- Stole passwords: Mimikatz and a dump of the Windows password-holding process (LSASS).
- **Switched off Windows Defender** and told it to ignore a folder.
- Created the account **`hacker`** and made it an administrator (03:12 - 03:16).
- Set up persistence: a scheduled task called "Updater" (runs every 5 minutes) and a fake "WindowsUpdater" service.
- Downloaded further tools using `certutil`, a built-in Windows program.
- On the Linux server, a scheduled job opened a remote-control connection to the attacker at 03:35.
- At 03:45, attempted to reach a second computer, `10.10.2.103`.

### Phase 3: Contacting the attacker (from 03:30)

The finance PC "phoned home" to `203.0.113.50` on port 4444:

- **20 connections, exactly 2 minutes apart** (03:30 - 04:08).
- **107 suspicious website lookups** from the same PC: 100 were made-up names that do not exist, 7 pointed to the attacker.
- **48 web requests** to `malware-c2-server.biz`, about every 30 minutes, **continuing until 03:00 the next day**, so the malware was still running 24 hours later.

The firewall allowed every one of the 40 connections to the attacker.

### Phase 4: Stealing data (03:50 - 04:41)

- 03:50: all files in `C:\Finance\` were compressed into one zip file.
- 03:52: the zip was encoded to disguise it.
- 03:55: a file named `ransomware.exe` was downloaded.
- **04:00 - 04:27: 10 transfers to the attacker, about 227 MB in total.** The largest normal transfer in the firewall log is about 5 KB.
- 04:00 - 04:41: 500 file writes on the Finance share.
- 04:30: `customer_data_export.zip` (about 15 MB) emailed to `tbrooks.personal@external-mail.local`.

## 4. Separate incident: phishing emails (09:30 - 09:38)

Six emails with very high spam scores (8.7 and 9.2; the highest score on any normal email is 1.5) were **all delivered**:

- 1 fake "IT support" password-reset email to `mwilson` (Mary Wilson, HR).
- 5 fake "CEO" requests to wire $50,000, sent from a lookalike address, to five employees.

At 09:35, `mwilson` opened the fake login page. **This email wave arrived about 8 hours after the first break-in, so it was not how the attacker got in.** The logs do not show whether it is related to the same attacker.

## 5. Separate incident: USB copying (22:00 - 22:35)

On the computer `WIN-FIN-004`, user `dlee` (Daniel Lee, Senior Accountant, Finance):

- 22:00 - 22:33: **200 customer files read** on the Finance share (about 23 MB). Normal file access in the logs happens between 08:00 and 17:59.
- 22:15: a **SanDisk Ultra 64GB** USB drive connected. It is the **only** USB storage device in the whole month; every other USB device was a keyboard, mouse or headset.
- 22:16 - 22:32: **50 files copied** to the drive.
- 22:35: drive disconnected.

This involves a different person, computer and time from the outside attack, with no link to `203.0.113.50`.

## 6. What the evidence does not show

- Files being **encrypted**. A ransomware file was downloaded and 500 writes occurred, but encryption is not proven.
- Whether the **customer file email** was sent by the attacker or by a person.
- **Which** 50 files were copied to the USB drive, or Daniel Lee's intent. He has a legitimate reason to use the Finance share. This needs a review with his manager and HR, not a conclusion.
- Whether the **phishing emails** came from the same attacker.
- What happened on `10.10.2.103`.

## 7. Recommendations

### Immediate

1. Isolate `WIN-FIN-001` and `LNX-WEB-001` from the network.
2. Disable `rthompson`; **delete the `hacker` account**; reset passwords for all accounts used on the affected machines.
3. Block `203.0.113.50` and `malware-c2-server.biz`.
4. Remove the "Updater" task, the "WindowsUpdater" service and the Linux cron job.
5. Investigate `10.10.2.103`.
6. Reset the password of `mwilson` and warn the five CEO-email recipients.
7. Treat the emailed and transferred customer data as **exposed** and begin the legal and customer-notification process.

### Preventive

| Gap found | Fix |
|---|---|
| Unlimited password guesses | Account lockout; alerts on repeated failures |
| VPN needs only a password | Multi-factor authentication |
| `root` login by password over SSH | Key-only SSH; disable `root` login |
| SMB reachable from outside | Block port 445 from the internet |
| Firewall allowed port 4444 and a 227 MB upload | Restrict outbound ports; alert on large uploads |
| Phishing delivered despite high spam scores | Quarantine messages above a spam threshold |
| Antivirus could be switched off | Enable tamper protection |
| USB storage allowed on finance PCs | Block USB storage by policy |
| No alerts for after-hours bulk file access | Add a detection rule |

## 8. Evidence
Every finding above comes from a Splunk search listed in `queries/investigation_searches.md`, and the key findings were cross-checked in at least one other log source.

| Finding | Primary source | Confirmed by |
|---|---|---|
| Attacker address | Windows security | Firewall, VPN, auth.log, Sysmon |
| Account takeover | Windows security | VPN, Sysmon |
| Backdoor account | Windows security | PowerShell, Sysmon |
| Beaconing | Sysmon | Firewall, proxy, DNS |
| Data theft | Firewall | PowerShell, email |
| USB copying | USB activity | File access |
