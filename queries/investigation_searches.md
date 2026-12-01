# Investigation Searches

Every Splunk search used in this investigation, in the order I asked the questions. Time range for all searches: **All time** (the data is from March 2024).

The logs are in `index=main`, and each search selects a file with `source="..."`.

---

## Question 1: Who is attacking the company?

```spl
index=main source="windows_security_logs.csv" event_id=4625
| stats count by source_ip
| sort - count
```

Event 4625 is a failed login. Most internal addresses have about 20-25 failures (normal typing mistakes). One outside address, **203.0.113.50**, has **157**.

---

## Question 2: Which account did they attack, and did they get in?

```spl
index=main source="windows_security_logs.csv" source_ip="203.0.113.50"
| stats count min(_time) AS first_seen max(_time) AS last_seen by event_name, user, workstation
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```

157 failed logins on `rthompson` at `WIN-FIN-001` (02:15 - 02:35), then 3 successful logins at 02:37.

---

## Question 3: What did the attacker do once inside?

```spl
index=main source="windows_security_logs.csv" user="rthompson" earliest="03/15/2024:02:37:00" latest="03/15/2024:04:00:00"
  (event_name="ProcessCreation" OR event_name="UserAccountCreated" OR event_name="UserAddedToLocalGroup" OR event_name="SpecialPrivilegesAssigned" OR event_name="NewServiceInstalled")
| sort 0 _time
| eval time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table time event_name command_line new_account group service_name service_binary
```

12 events: password-stealing commands, creation of the `hacker` account, promotion to administrator, a scheduled task, a fake service, and tool downloads.

---

## Question 4: Did the infected computer "phone home"?

**4a. Connections to the attacker**

```spl
index=main source="sysmon_events.csv" event_name=NetworkConnection dest_ip="203.0.113.50"
| sort 0 _time
| table _time host user dest_ip dest_port
```

20 connections from `WIN-FIN-001` to port 4444, exactly 2 minutes apart, 03:30 - 04:08.

**4a (summary version)**

```spl
index=main source="sysmon_events.csv" event_name=NetworkConnection dest_ip="203.0.113.50"
| stats count min(_time) AS first_connection max(_time) AS last_connection values(dest_port) AS port by host
| convert ctime(first_connection) ctime(last_connection)
```

**4b. The heartbeat as a chart** (use the Column Chart visualization)

```spl
index=main source="sysmon_events.csv" event_name=NetworkConnection dest_ip="203.0.113.50"
| timechart span=2m count
```

**4c. Did the firewall stop it?**

```spl
index=main source="firewall_logs.csv" dst_ip="203.0.113.50"
| stats count by action dst_port rule
```

All 40 connections were `ALLOW`: 30 on port 4444 and 10 on port 443.

---

## Question 5: What was stolen?

**5a. Data leaving the network**

```spl
index=main source="firewall_logs.csv" src_ip="10.10.2.101" dst_ip="203.0.113.50" dst_port=443
| eval MB_sent=round(bytes_sent/1024/1024,1)
| table _time src_ip dst_ip dst_port MB_sent
| addcoltotals MB_sent
```

10 transfers every 3 minutes from 04:00 to 04:27, about 227 MB in total. The largest normal transfer in the firewall log is about 5 KB.

**5b. Preparing the data**

```spl
index=main source="powershell_logs.csv" user="rthompson" (script_block="*Compress-Archive*" OR script_block="*certutil*" OR script_block="*ransomware*")
| sort 0 _time
| table _time script_block
```

Zip of `C:\Finance\*` (03:50), encoding with `certutil` (03:52), ransomware download (03:55).

**5c. Email exfiltration**

```spl
index=main source="email_logs.csv" sender="rthompson@aceptech.local" attachment="*.zip"
| table _time sender recipient subject attachment size_bytes
```

At 04:30, `customer_data_export.zip` (about 15 MB) sent to an outside personal address.

---

## Question 6: Was the finance computer the only door?

**6a. VPN**

```spl
index=main source="vpn_logs.csv" user="rthompson" source_ip="203.0.113.50"
| stats count min(_time) AS first max(_time) AS last by event
| convert ctime(first) ctime(last)
```

50 failed logins (01:00 - 01:49) and 1 successful connection (02:10).

**6b. SSH on the Linux server**

```spl
index=main source="auth.log" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count min(_time) AS first max(_time) AS last by src_ip
| convert ctime(first) ctime(last)
```

300 failed `root` logins from `203.0.113.50`, 01:30 - 01:44.

**6c. What happened on the server afterwards**

```spl
index=main (source="auth.log" OR source="cron.log" OR source="syslog.log") "203.0.113.50" NOT "Failed password"
| sort 0 _time
| table _time _raw
```

`root` login accepted (02:05), malicious script run (02:06), a blocked connection (03:30), and a cron job opening a remote-control channel (03:35).

---

## Question 7: What else was happening that day?

**7a. Suspicious emails**

```spl
index=main source="email_logs.csv" spam_score>5
| sort 0 _time
| table _time sender recipient subject attachment spam_score action
```

6 phishing emails, 09:30 - 09:38, all delivered.

**7b. Did anyone click?**

```spl
index=main source="proxy_logs.csv" dest_url="*abctech-helpdesk.tk*"
| table _time user src_ip dest_url method status_code
```

`mwilson` opened the fake login page at 09:35.

**7c. Malware contacting its server through the web proxy**

```spl
index=main source="proxy_logs.csv" dest_url="*malware-c2-server.biz*"
| stats count min(_time) AS first max(_time) AS last by user src_ip method
| convert ctime(first) ctime(last)
```

48 requests, about every 30 minutes, from 15 March 03:30 to 16 March 03:00.

**7d. Strange website lookups**

```spl
index=main source="dns_logs.csv" NOT query="*.com" NOT query="*.us"
| stats count by src_ip response
```

All normal lookups end in `.com` or `.us`. The finance PC made 107 others: 100 to names that do not exist (`NXDOMAIN`) and 7 that pointed to the attacker.

---

## Question 8: The USB incident

**8a. Customer files read late at night**

```spl
index=main source="file_access_logs.csv" user="dlee" action="Read" share="*Finance" earliest="03/15/2024:21:00:00" latest="03/15/2024:23:59:59"
| stats count min(_time) AS first max(_time) AS last sum(size_bytes) AS bytes
| eval MB=round(bytes/1024/1024,1)
| convert ctime(first) ctime(last)
| table count first last MB
```

200 files read between 22:00 and 22:33, about 23 MB.

**8b. USB activity**

```spl
index=main source="usb_activity_logs.csv" user="dlee" device_type="USB Mass Storage"
| stats count min(_time) AS first max(_time) AS last by event device_name
| convert ctime(first) ctime(last)
```

A SanDisk drive connected at 22:15, 50 files copied (22:16 - 22:32), disconnected at 22:35.

**8c. Is a USB storage drive normal here?**

```spl
index=main source="usb_activity_logs.csv" event="DeviceConnected"
| stats count by device_type
```

Headset 185, Mouse 162, Keyboard 153, **Mass Storage 1**.

**8d. Activity by hour of day** (use the Column Chart visualization)

```spl
index=main source="file_access_logs.csv"
| eval hour=strftime(_time,"%H")
| stats count by hour
```

Normal work is between 08 and 17. The bars at 04 and 22 are the two incidents.

---

## Bonus: add employee names to any result

If you have defined the `user_accounts.csv` lookup, this adds real names, departments and job titles to any search that has a `user` field:

```spl
| lookup user_accounts.csv username AS user OUTPUT full_name department job_title
```
