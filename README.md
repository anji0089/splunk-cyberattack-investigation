# Investigating a Cyberattack with Splunk

**A simulated company breach, solved step by step from log data.**
*By Anji Gajula, cybersecurity graduate aiming for a SOC Analyst role.*

---

## The story in 60 seconds

A company's computers record everything that happens on them. These records are called **logs**. In this project I used **Splunk**, a tool that searches logs, to work out what happened during one night of a simulated cyberattack.

Here is what I found:

1. **An outside attacker guessed passwords 507 times** across three different doors into the company: the remote-access VPN, a Linux web server, and a finance computer.
2. **The guessing worked on all three.** The attacker got in.
3. **Inside, they stole passwords, created a hidden administrator account named "hacker", and set up malware** that contacted them every 2 minutes.
4. **About 227 MB of finance data was sent out**, and a customer database file was emailed to an outside address.
5. **The company's firewall allowed all of it.** Nothing blocked the attacker.
6. A **separate, unrelated incident** was also in the logs: an employee copied 50 customer files to a USB drive at 10 PM.

Everything below shows how I found each of these, with the evidence.

---

## Timeline of the attack (15 March 2024)

| Time | What happened | Plain English |
|---|---|---|
| 01:00 - 01:49 | 50 failed VPN logins | Attacker guessing a password |
| 01:30 - 01:44 | 300 failed SSH logins as `root` | Guessing the password of the most powerful account on a Linux server |
| 02:05 | SSH login as `root` succeeds | **In** through the first door |
| 02:10 | VPN login succeeds | **In** through the second door |
| 02:15 - 02:35 | 157 failed logins on a finance PC | Guessing again |
| 02:37 | Login succeeds | **In** through the third door |
| 03:05 - 03:11 | Password-stealing tools run, antivirus switched off | Stealing credentials and disabling protection |
| 03:12 - 03:16 | Account `hacker` created and made administrator | A backdoor for later |
| 03:20 - 03:25 | Scheduled task and fake "WindowsUpdater" service | Malware set to keep running |
| 03:30 onward | Computer contacts attacker every 2 minutes | The malware "phoning home" |
| 03:50 - 03:55 | Finance files zipped and disguised, ransomware downloaded | Preparing to steal and lock |
| 04:00 - 04:27 | About 227 MB sent to the attacker | **Data theft** |
| 04:30 | Customer database file emailed to an outside address | More data leaving |
| 09:30 - 09:38 | 6 phishing emails delivered to staff | Possibly a second wave |
| 22:00 - 22:35 | 200 customer files read, 50 copied to a USB drive | **Separate** insider-risk incident |

---

## Key evidence (screenshots)


**1. One outside address stands out in failed logins**
![Failed logins by address](screenshots/01_failed_logins_by_ip.png)

**2. 157 failures, then a success: the break-in**
![Break-in](screenshots/02_attacker_account_and_success.png)

**3. Malware contacting the attacker at regular intervals**
![Beaconing chart](screenshots/04b_beacon_chart.png)

**4. About 227 MB leaving the company**
![Data leaving](screenshots/05a_data_exfiltration.png)

**5. Activity outside working hours (4 AM and 10 PM)**
![Activity by hour](screenshots/08d_activity_by_hour.png)

**6. The full dashboard (all findings on one screen)**
![Dashboard](screenshots/09_dashboard.png)

**7. Employee names added to the results with a lookup**
![Employee lookup](screenshots/10_employee_lookup.png)

---

## What the company should do

**Right now**
- Disconnect the finance PC and the Linux web server from the network.
- Disable the `rthompson` account and **delete the `hacker` account**.
- Block the attacker's address `203.0.113.50` on the firewall.
- Reset passwords for every account that logged in on the affected machines.
- Check the second computer the attacker tried to reach (`10.10.2.103`).

**To prevent it next time**
- Require **multi-factor authentication** on the VPN.
- **Lock accounts** after a number of failed logins.
- Turn off password login for `root` on SSH.
- Block unusual outbound connections (like port 4444) and raise an alert on very large uploads.
- Send high-spam-score emails to quarantine instead of delivering them.
- Block USB storage on finance computers.
- Alert on bulk file access outside working hours.

---

## What I am careful *not* to claim

Good analysts say what the evidence does **not** show:

- **Ransomware:** the logs show a ransomware file being downloaded and 500 file writes on the finance share. They do **not** prove files were encrypted.
- **Phishing:** the phishing emails arrived about 8 hours *after* the first break-in, so they were **not** how the attacker got in.
- **The emailed customer file:** it was sent from the compromised account. The logs can't show whether the attacker did it or a person did.
- **The USB incident:** the employee is allowed to use that data for work. The logs show unusual behaviour that needs a **review**, not proof of wrongdoing. They also don't show *which* 50 files were copied.

---

# Technical details

## Tools and data

- **Splunk Enterprise** for searching and charting
- **Splunk Search Processing Language (SPL)** for the searches
- **13 log sources, over 61,000 events,** plus an employee list used as a lookup

| Log source | What it records |
|---|---|
| `windows_security_logs.csv` | Windows logins, new accounts, process starts |
| `sysmon_events.csv` | Detailed Windows activity: processes, network connections |
| `powershell_logs.csv` | PowerShell commands that were run |
| `auth.log`, `syslog.log`, `cron.log` | Linux logins, system messages, scheduled jobs |
| `firewall_logs.csv` | Allowed and blocked network traffic |
| `vpn_logs.csv` | Remote-access logins |
| `proxy_logs.csv` | Web browsing |
| `dns_logs.csv` | Website name lookups |
| `email_logs.csv` | Email traffic |
| `file_access_logs.csv` | File server activity |
| `usb_activity_logs.csv` | USB devices connected and files copied |
| `user_accounts.csv` | Employee names, departments, computers |

## Method

1. **Loaded** all logs into Splunk. The three Linux logs had no year in their timestamps, so I added 2024 first so the timeline would line up with the other sources.
2. **Started from questions,** not from the answer: who is attacking, which account, what did they do, did anything phone home, what was taken, which other doors were used, what else was going on.
3. **Built a dashboard** (`dashboards/finance_breach_dashboard.xml`) that puts the key numbers and charts on one screen.
4. **Cross-checked the key findings in a second log source.** For example, the finance PC contacting the attacker showed up in Sysmon, the firewall, the proxy and DNS.
5. **Did not use the `category` column** in the dataset, which labels events as normal or malicious. A real SOC would not have that answer key, so the investigation relied on behaviour only.

All searches are in [`queries/investigation_searches.md`](queries/investigation_searches.md).

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1133 External Remote Services, T1078 Valid Accounts | VPN login after 50 failures |
| Credential Access | T1110 Brute Force | 507 failed logins over VPN, SSH, SMB |
| Lateral Movement | T1021.002 SMB, T1021.004 SSH | Network logon to the finance PC, root SSH |
| Execution | T1059.001 PowerShell, T1059.004 Unix Shell | `IEX DownloadString`, `curl ... \| bash` |
| Credential Access | T1003.001 LSASS Memory | LSASS dump, Mimikatz |
| Defense Evasion | T1562.001 Disable or Modify Tools | Defender real-time monitoring turned off |
| Persistence | T1136.001 Create Account, T1053.005 Scheduled Task, T1543.003 Windows Service, T1053.003 Cron | `hacker` account, "Updater" task, "WindowsUpdater" service, cron reverse shell |
| Command and Control | T1071 Application Layer Protocol, T1568.002 Domain Generation Algorithms, T1105 Ingress Tool Transfer | Beaconing, 100 made-up domain lookups, `certutil` downloads |
| Collection | T1560 Archive Collected Data, T1132 Data Encoding | `Compress-Archive`, `certutil -encode` |
| Exfiltration | T1041 Exfiltration Over C2 Channel, T1052.001 Exfiltration over USB | About 227 MB out over port 443, USB copy |
| Initial Access | T1566 Phishing | 6 emails, one fake login page opened |
| Impact (not confirmed) | T1486 Data Encrypted for Impact | Ransomware download only |

## Skills shown

Log analysis across Windows, Linux, network and email sources, SPL (stats, rex, eval, timechart, lookups), timeline reconstruction, mapping findings to MITRE ATT&CK, and writing for non-technical readers.

## Limitations

- The data is **simulated**, so it is cleaner than real logs.
- I did not build automated alerts. That would be a natural next step.
- All times are as recorded in the logs, with no time-zone conversion.

## Data credit

The log files come from the **ACEP SOC Lab** training dataset by Anisetti Chaitanya Eshwar Prasad (AcepTech). The raw data is not included in this repository. Everything else here, the investigation, searches, charts and report, is my own work.

## Repository layout

```
README.md                      this file
report/incident_report.md      the full incident report
queries/investigation_searches.md   every Splunk search with plain-English notes
dashboards/finance_breach_dashboard.xml   the Splunk dashboard (import via Source)
screenshots/                   evidence images
```

## About me

**Anji Gajula**, B.Tech in Cybersecurity (2026), Hyderabad. Looking for an entry-level SOC Analyst role.
LinkedIn: *https://www.linkedin.com/in/anji-gajula-6b8712292/*
