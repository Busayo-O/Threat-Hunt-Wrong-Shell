🕵️‍♀️ Threat Hunt Report: **Wrong Shell**

Analyst: Busayo O

Date Completed: 2026-11-07

Environment Investigated: NL-WS01 (10.1.10.4) - Windows Workstation - sarah.cole

Timeframe: 15 Oct 2026, 10:00 - 17:00 UTC

## 🧠 Scenario Overview

Pacific Watch SOC received two reports on the morning of 15 October 2026. An IT administrator flagged unusual outbound HTTP traffic from workstation NL-WS01, noting repeated connections to an unfamiliar domain. Separately, the workstation's assigned employee reported receiving a suspicious email containing a link she may have clicked for Netflix around the same time. The workstation belongs to sarah.cole in the corporate office. Initial triage confirms the outbound traffic is still active at the time of handover. No security alerts were triggered despite the reported activities. The environment was equipped with Sysmon and Windows Security audit logging, with all telemetry ingested into an Azure Log Analytics workspace.


---

## 🎯 Executive Summary
The investigation revealed a potential workstation compromise involving unauthorized remote access, malicious process execution, credential collection, registry-based persistence, and HTTP-based command-and-control (C2) communication. Investigation indicated activity consistent with post-exploitation frameworks and hands-on-keyboard intrusion techniques, including the masquerading of malicious executables as legitimate Windows processes.
The investigation leveraged Kusto Query Language (KQL), Sysmon telemetry, and Windows Security event logs to identify indicators of compromise (IOCs), establish the attack timeline, determine the extent of the potential compromise, and identify security detection gaps.
The primary objective was to reconstruct the adversary's activities and provide actionable findings to support incident response, remediation, and improved security detection capabilities.


---

## ✅ Completed Flags

| Flag # | Objective | Value |
|--------|-----------|-------|
| **Start** | First suspicious machine | `NL-WS01` |
| **1** | The Suspicious Process | `\Users\sarah.cole.NL-WS01\Downloads\svchost1.exe` |
| **2** | C2 domain | `egravy.com` |
| **3** | C2 addresses | `5.182.33.151, 185.196.9.213` |
| **4** | Transport channel (port) | `80` |
| **5** | Delivering application | `"msedge.exe (\Program Files (x86)\Microsoft\Edge\Application\msedge.exe)"` |
| **6** | Beacon creation time | `2026-10-15T10:07:52.353Z` |
| **7** |Beacon session ID | `"2"` |
| **8** | Attacker source IP | `187.15.135.77` |
| **9** | Attacker WorkstationName | `kali` |
| **10** | Legitimate sessions' WorkstationName | `DESKTOP-AMOL2RQ` |
| **11** | Brute force used? | `No (no 4625 events)` |
| **12** | Wrong-OS command | `ls` |
| **13** | Alternative escalation tool| `secedit.exe (secedit /configure /db \Users\sarah.cole\AppData\Local\Temp\cfg.db /cfg \Users\sarah.cole\AppData\Local\Temp\security.inf /areas USER_RIGHTS)` |
| **14** | Privilege escalation succeeded | `No (no 4732 or 4704 events)` |
| **15** | Human or automated | `Human typing live` |
| **16** | Credential file | `passwords.txt` |
| **17** | Legitimate first open of credential file | `10:01:54 UTC (notepad.exe via explorer.exe)` |
| **18** | Exfiltration command	 | `download` |
| **19** | Files exfiltrated | `passwords.txt (2026-10-15T14:02:17Z), vpn-access-notes.txt (2026-10-15T14:03:06Z)` |
| **20** | Staging performed | `No` |
| **21** | Persistent beacon filename | `imageloader.exe` |
| **22** | Hiding directory | `picture-loader (mkdir at 2026-10-15T15:17:05Z)` |
| **23** | Deleted intermediate file | `sishelper.exe (del /f /q at 2026-10-15T15:15:54Z)` |
| **24** | Registry Run value name | `image` |
| **25** | Registry autorun path | `HKEY_CURRENT_USER\S-1-5-21-3266493906-2664007299-890071716-1000\Software\Microsoft\Windows\CurrentVersion\Run` |
| **26** | Naming pattern assessment | `Deliberate` |
| **27** | Lateral movement attempted | `No (only the two external C2 IPs)` |
| **28** | Root cause: exposed service | `RDP` |
| **29** | Threat contained at window close | `No (last C2 connection 2026-10-15T16:46:33Z)` |
| **30** | Single change to break persistence | `Delete the image value from the Run key` |


---
## Flag by Flag

### Starting Point – Identifying the Initial System

**Objective:**
Determine where to begin hunting based on provided indicators.

**Intel Given:**
- Alert: unusual outbound HTTP traffic from a workstation to an unfamiliar domain
- A Netflix-branded phishing email reported by the user (sarah.cole)
- Timeframe centers around 15 October 2026, 10:00-17:00 UTC

**Identified System:**
NL-WS01

**Reasoning:**
Using the provided telemetry, NL-WS01 showed repeated outbound connections from a process running out of the user's Downloads folder, and its activity matched the hunt window:

- First seen: 2026-10-15 10:07:52 (beacon process created)

- Last seen: 2026-10-15 16:46:33 (last C2 connection)

This aligns with the operational timeline in question.

**KQL Query Used:**
```
SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| summarize ConnectionCount=count() by Image
| order by ConnectionCount desc
```
<img width="1212" alt="image" src="https://i.imgur.com/TLvILcG.png" />


### 🪪 Flag 1 – The Suspicious Process

**Objective:**
Network logs from NL-WS01 show repeated outbound connections to external addresses. Identify the process responsible for this traffic.

**What to Hunt:**
Outbound connections in SysmonNetwork_CL (Event ID 3) from NL-WS01 grouped by Image, to find which process is making repeated external connections. Compare each process name against its expected path: a system process such as svchost.exe should only run from \Windows\System32\, so a copy launched from a user folder like Downloads is a red flag.

**Identified Activity:**
\Users\sarah.cole.NL-WS01\Downloads\svchost1.exe (PID 6468) made 27 outbound connections to the external addresses 5.182.33.151 and 185.196.9.213 over port 80. The legitimate \Windows\System32\svchost.exe made 3,792 connections in the same window, so the beacon is easy to miss by volume alone. It stands out only when you check the image path and name.

**Why It Matters:**
The process svchost1.exe at PID 6468 maintained persistent outbound connections to 5.182.33.151 and 185.196.9.213 over port 80. The name mimics the legitimate Windows service svchost.exe, but the real service never runs from a user's Downloads folder

**KQL Query Used:**
```SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| summarize ConnectionCount=count() by Image
| order by ConnectionCount desc

```
<img width="1212" alt="image" src="https://i.imgur.com/uDMlQ5M.png" />


### 🛰️ Flag 2 – C2 Domain

**Objective:**
DNS query logs from the host reveal the domain the suspicious process is resolving. What domain is the beacon reaching?

**What to Hunt:**
DNS lookups from svchost1.exe in SysmonDNS_CL (Event ID 22). QueryName gives the domain and QueryResults gives the IPs returned, which you then match against the destinations in SysmonNetwork_CL

**Identified Activity:**
svchost1.exe resolved egravy.com three times during the session, at 10:07:51, 10:22:20 and 10:34:22 UTC. Each lookup returned both 5.182.33.151 and 185.196.9.213, the same two addresses the beacon connects to over port 80. It was the only domain the beacon resolved.

**Why It Matters:**
The beacon resolved egravy.com three times during the session (10:07:51, 10:22:20, 10:34:22), each query returning both C2 addresses. The domain egravy.com has no legitimate association with the host or its user. It served as the sole DNS resolution target for the beacon throughout the session.

**KQL Query Used**
```
SysmonDNS_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where Image endswith "svchost1.exe"
| project OriginalTime, QueryName, QueryResults, Image
| order by OriginalTime asc
```
<img width="1212" alt="image" src="https://i.imgur.com/9D9UOvV.png" />


### 📄 Flag 3 – C2 Addresses

**Objective:**
The C2 domain resolves to two IP addresses. The beacon alternates between them across its connections. Identify every external IP the beacon contacts

**What to Hunt:**
Destination IPs for the beacon's connections in SysmonNetwork_CL, filtered to svchost1.exe. They are Cross-check against the QueryResults. The C2 domain returned in SysmonDNS_CL.

**Identified Activity:**
svchost1.exe connected to two addresses only: 5.182.33.151 (20 connections) and 185.196.9.213 (7 connections), both on port 80. These are the same two addresses egravy.com resolved to, and the beacon alternates between them across its connections.

**Why It Matters:**
Two addresses behind one domain points to redundant C2 servers, so blocking only one would not cut the channel. Both are tied to known Havoc C2 infrastructure shared across campaigns. Block both at the perimeter and search for them in other hosts' network logs.

**KQL Query Used:**
```
SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where Image endswith "svchost1.exe"
| where DestinationIp in ("5.182.33.151", "185.196.9.213")
| summarize ConnectionCount=count() by DestinationPort
| order by ConnectionCount desc 
```
<img width="1212" alt="image" src="https://i.imgur.com/I2GNqHS.png" />


### ⏱️ Flag 4 – Transport Channel

**Objective:**
All beacon connections use the same destination port. What port does the C2 traffic uses?

**What to Hunt:**
The distinct DestinationPort values for the beacon process in SysmonNetwork_CL.

**Identified Activity:**
svchost1.exe sent all its traffic to 5.182.33.151 and 185.196.9.213 on TCP port 80 only

**Why It Matters:**
Port 80 (HTTP) is a common choice for C2 traffic because it blends with legitimate browsing and is rarely blocked by egress filters. The lack of TLS (port 443) means the C2 traffic content is visible to any network monitoring between the host and the destination, though in this environment no network-level inspection caught it.

**KQL Query Used** 
```
SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where Image endswith "svchost1.exe"
| distinct DestinationPort
```
<img width="1212" alt="image" src="https://i.imgur.com/iLpHUYT.png" />


### ⚙️ Flag 5 – Delivery Application

**Objective:**
Trace the beacon backward to find which application delivered and launched it, which shows how it got onto the workstation

**What to Hunt:**
The process creation event for svchost1.exe in SysmonProcess_CL, focusing on ParentImage and CommandLine. A malicious file in Downloads whose parent is a browser or email client points to the delivery route

**Identified Activity:**
At 10:07:52 UTC, NL-WS01\sarah.cole ran \Users\sarah.cole.NL-WS01\Downloads\svchost1.exe with \Program Files (x86)\Microsoft\Edge\Application\msedge.exe as the parent. That's two seconds before the beacon's first DNS lookup of egravy.com at 10:07:54 UTC. The file sat in the user's Downloads folder and was started from the browser

**Why It Matters:**
Microsoft Edge (msedge.exe) spawned svchost1.exe directly, indicating the file was downloaded and executed from the browser. This is consistent with a drive-by download or a direct file execution from a phishing link. The browser acts as the initial delivery vector.

**KQL Query Used:**
```
SysmonProcess_CL
| where Computer contains "NL-WS01"
| where Image contains "svchost1"
| project OriginalTime, Image, ParentImage, CommandLine, User, ProcessId, TerminalSessionId
```
<img width="1212" alt="image" src="https://i.imgur.com/rKJ0zm2.png" />


### 💾 Flag 6 – Execution Timestamp

**Objective:**
Determine the exact time the beacon process was created on NL-WS01 which fixes the start of malicious execution on the host and anchors the rest of the timeline..

**What to Hunt:**
The process creation event for svchost1.exe in SysmonProcess_CL, taking the earliest OriginalTime

**Identified Activity:**
\Users\sarah.cole.NL-WS01\Downloads\svchost1.exe was created at 10:07:52 UTC on 15 Oct 2026 under NL-WS01\sarah.cole, launched by msedge.exe. Its first DNS lookup of egravy.com followed at 10:07:54

**Why It Matters:**
The beacon process was created at 10:07:52 UTC, roughly three minutes after the attacker's first logon at 10:04:22. This short gap between access and execution suggests the attacker had the payload ready and knew exactly what to do once connected.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 09:30:00) .. datetime(2026-10-15 11:00:00))
| where Computer contains "NL-WS01"
| where Image endswith "svchost1.exe"
| summarize FirstCreated=min(OriginalTime)
| extend TimeUTC = format_datetime(FirstCreated, "HH:mm:ss")
```

<img width="1212" alt="image" src="https://i.imgur.com/Djq6Icp.png" />

### 📎 Flag 7 – Session Context

**Objective:**
Find the Windows session ID the beacon runs under, to show whether it's in an interactive user session or a non-interactive one such as session 0

**What to Hunt:**
The svchost1.exe process creation event in SysmonProcess_CL, reading the TerminalSessionId column

**Identified Activity**
The process creation row for PID 6468 shows TerminalSessionId = 2, running as NL-WS01\sarah.cole, created at 10:07:52.353 UTC (UtcTime). Session 2 is an interactive user session, not the services session.

**Why It Matters:**
Session 2 is an interactive user session, not the Session 0 service session where the real svchost.exe operates. Legitimate Windows services launched by services.exe always run in Session 0 under the SYSTEM account.Real svchost.exe service hosts run in session 0, so a svchost-named process in session 2 is a clear masquerading indicator. It also shows the beacon runs inside sarah.cole's logged-in desktop session, so the operator's commands execute with her interactive context

**KQL Query Used**:
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 09:30:00) .. datetime(2026-10-15 11:00:00))
| where Computer contains "NL-WS01"
| where Image endswith "svchost1.exe"
| project OriginalTime, ProcessId, TerminalSessionId, User, ParentImage
```

<img width="1212" alt="image" src="https://i.imgur.com/qN9AHwB.png" />

### 🗂️ Flag 8 – Process Legitimacy

**Objective:**
Decide whether svchost1.exe is a genuine Windows service host or a masquerading binary, by comparing it with how the real svchost.exe behaves

**What to Hunt:**
The process attributes that are fixed for the real service host: path, parent, session and account. Any mismatch is a masquerading indicator.

**Identified Activity:**
| Attribute | Real svchost.exe | This instance |
|--------|-----------|-------|
| Path | C:\Windows\System32\ | \Users\sarah.cole.NL-WS01\Downloads\svchost1.exe |
| Name | svchost.exe | svchost1.exe |
| Parent | services.exe | msedge.exe |
| Session | 0 | 2 |
| Account | SYSTEM or another service account | NL-WS01\sarah.cole |
| Integrity | System | Medium |
| Network |Windows service traffic | Port 80 beaconing to egravy.com |

**Why It Matters:**

The process fails every characteristic of a legitimate svchost.exe instance. Any one mismatch would be suspicious, and five together make this a masquerading binary. The name was chosen to blend into a process list. Real service hosts are the most numerous processes on a Windows machine so an analyst skimming Task Manager or logs could pass over a lookalike. The reliable detections are behavioural: alert on svchost-named processes outside System32, with a parent other than services.exe, or in a non-zero session. MITRE T1036.005 (Masquerading: Match Legitimate Name or Location).

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 09:30:00) .. datetime(2026-10-15 11:00:00))
| where Computer contains "NL-WS01"
| where Image has "svchost"
| summarize count() by Image, ParentImage, User, TerminalSessionId
```
<img width="1212" alt="image" src="https://i.imgur.com/t2gunQ9.png" />


### 🗝️ Flag 9 – Attacker Source

**Objective:**
Logon events (Event ID 4624) from NL-WS01 show multiple external IP addresses connecting during the window. One IP appears shortly before the beacon starts and carries a distinctive workstation identifier. Identify which external IP the attacker connected from?

**What to Hunt:**
Successful external logons (Event ID 4624) in SecurityEvent_CL, grouped by IpAddress and WorkstationName, then compared against the beacon's start time

**Identified Activity:**
Only 187.15.135.77 has a distinctive name, kali, and its RDP logon at 10:04:29 comes about three minutes before the beacon started at 10:07:52
| IP | WorkStation name | Logon Type/ First Logon (UTC)  | 
|--------|-----------|-------|
| 84.233.199.115 | DESKTOP-AMOL2RQ | 3/ 10:00:57 | 
| 187.15.135.77 | Kali | 3/ 10:04:22 |
| 187.14.57.251 | DESKTOP-AMOL2RQ | 3/10:36:32 |

**Why It Matters:**
The attacker authenticated from 187.15.135.77 at 10:04:22 UTC via NTLM, followed by a Negotiate session from the same IP seconds later. The three-minute gap between logon and beacon execution is consistent with a human operator downloading and launching a payload manually.

**KQL Query Used:**
```
SecurityEvent_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and EventID == 4624
| where not(ipv4_is_private(IpAddress)) and IpAddress !in ("-", "::1", "127.0.0.1", "")
| summarize FirstLogon=min(OriginalTime), Logons=count() by IpAddress, WorkstationName, LogonType
| order by FirstLogon asc
```
<img width="1212" alt="image" src="https://i.imgur.com/OL6qZgu.png" />

### ⏰ Flag 10 – Attacker Platform

**Objective:**
Identify the workstation name the attacker's logon recorded, which reveals the platform they connected from

**What to Hunt:**
The WorkstationName on 4624 events from the attacker's IP, 187.15.135.77, in SecurityEvent_CL.

**Identified Activity:**
187.15.135.77 made an NTLM network logon (type 3) at 10:04:22 UTC with WorkstationName = kali. 

**Why It Matters:**
The WorkstationName 'kali' is the default hostname for Kali Linux, a penetration testing distribution. This is a significant operational security failure by the attacker: leaving the default hostname exposes the tooling platform. A careful operator would have changed the hostname before conducting operations

**KQL Query Used:**
```
SecurityEvent_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and EventID == 4624 and IpAddress == "187.15.135.77"
| project OriginalTime, LogonType, WorkstationName, AuthenticationPackageName
| order by OriginalTime asc
```

<img width="1212" alt="image" src="https://i.imgur.com/SBBWaQ2.png" />


### 🧭 Flag 11 – Legitimate Workstation

**Objective:**
Identify the workstation name shared by the other two external sessions, to establish the baseline the attacker's kali logon is compared against.

**What to Hunt:**
The WorkstationName on external 4624 events from the two IPs other than the attacker's, grouped by IP in SecurityEvent_CL

**Identified Activity:**
84.233.199.115 (first logon 10:00:57 UTC) and 187.14.57.251 (first logon 10:36:32) both show DESKTOP-AMOL2RQ on their NTLM network logons (type 3). Their other rows list NL-WS01, the target machine's own name, so ignore those.

**Why It Matters:**
Two IPs share the WorkstationName DESKTOP-AMOL2RQ:

84.233.199.115 at 10:01:01 (start of window, likely office network)
187.14.57.251 at 10:36:32 (end of window, likely home or mobile network)

Neither IP carries the 'kali' identifier. The workstation name provides a reliable pivot when the same account appears from different IPs.

**KQL Query Used:**
```
SecurityEvent_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and EventID == 4624
| where not(ipv4_is_private(IpAddress)) and IpAddress !in ("-", "::1", "127.0.0.1", "")
| where IpAddress != "187.15.135.77"
| summarize Logons=count() by IpAddress, WorkstationName, LogonType
```
<img width="1212" alt="image" src="https://i.imgur.com/jALDykI.png" />


### ⏱️ Flag 12 – Brute Force Assessment

**Objective:**
Determine whether the attacker got in by guessing or brute-forcing sarah.cole's password.

**What to Hunt:**
Failed logons (Event ID 4625) for sarah.cole, or from the attacker's IP 187.15.135.77, before the first successful 4624. Password guessing leaves a run of failures before any success.

**Identified Activity:**
The query returns no 4625 events for sarah.cole during or before the window. The attacker's first logon from 187.15.135.77 succeeded immediately, with an NTLM network logon at 10:04:22 UTC from kali, then RDP at 10:04:29.

**Why It Matters:**
The absence of Event ID 4625 (failed logon) entries rules out brute force and password spraying. The attacker logged in on the first attempt with valid credentials. Combined with the employee's report of a suspicious Netflix-branded email, the most likely credential acquisition method is phishing: the email directed sarah.cole to a credential harvesting page where she entered her work password
**KQL Query Used:**
```
SecurityEvent_CL
| where Computer contains "NL-WS01"
| where EventID == 4625
| where Account has "sarah.cole" or IpAddress == "187.15.135.77"
| summarize Failures=count(), First=min(OriginalTime), Last=max(OriginalTime) by Account

```
<img width="1212" alt="image" src="https://i.imgur.com/jFxnmJ6.png" />


### 📂 Flag 13 – Operator Tell

**Objective:**
Find the first sign that a human is typing commands through the beacon, by spotting a command that isn't native to Windows.

**What to Hunt:**
cmd.exe children of the beacon in SysmonProcess_CL whose CommandLine starts with a Linux-style listing command, ahead of the Windows equivalent.

**Identified Activity:**
The beacon (svchost1.exe) spawned cmd.exe with /c ls Users\sarah.cole\D... twice at about 12:20 and 12:21 UTC. The operator then retyped it as /c dir Users\sarah.cole\D..., several times through about 12:25

**Why It Matters:**
ls doesn't exist in cmd.exe, so it fails, and the fast switch to dir shows a person correcting a mistake in real time. That's strong evidence of hands-on-keyboard activity by someone used to Linux, consistent with the kali workstation name.

**KQL Queries Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and User has "sarah.cole"
| where Image has "cmd.exe" and CommandLine has_any ("/c ls", "/c dir")
| order by OriginalTime asc
| project OriginalTime, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/HbFyIuN.png" />

### ☁️ Flag 14 – Alternative escalation tool

**Objective:**
Identify the alternative tool the operator turned to for privilege escalation once the standard group-modification command failed.

**What to Hunt:**
modification attempts such as net localgroup in SysmonProcess_CL, then the next different security-related executable that follows them.

**Identified Activity:**
At 12:16 UTC the operator ran cmd.exe /c net localgroup administrators sarah.cole /add, which failed. At 14:01 UTC they ran secedit /configure /db \Users\sarah.cole\AppData\Local\Temp\cfg.db /cfg \Users\sarah.cole\AppData\Local\Temp\security.inf /areas USER_RIGHTS. The process image is \Windows\System32\SecEdit.exe, started by cmd.exe under the beacon.

**Why It Matters:**
At 14:01:35, the operator ran secedit /configure, attempting to apply a security configuration database that would grant elevated rights. Like the two net localgroup attempts before it (12:15:35 with a typo, 12:16:40 with correct syntax), this failed because sarah.cole runs at Medium integrity with no administrative rights. The absence of both Event ID 4732 (group membership change) and Event ID 4704 (user rights assignment) confirms none of the three attempts succeeded.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and User has "sarah.cole"
| where CommandLine has_any ("net localgroup", "secedit")
| order by OriginalTime asc
| project OriginalTime, Image, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/jOXsxRm.png" />

### 🌐 Flag 15 – Escalation Proof

**Objective:**
Determine whether either escalation attempt, the group modification or the secedit policy import, actually changed anything on the host

**What to Hunt:**
Event ID 4732 (member added to a local group) and 4704 (user right assigned) in SecurityEvent_CL for the attack window.

**Identified Activity:**
The query returned 0 rows. The two attempts were net localgroup administrators sarah.cole /add at 12:16 UTC and secedit /configure ... /areas USER_RIGHTS at 14:01 UTC. Neither produced a 4732 or 4704.

**Why It Matters:**
Three escalation attempts, three failures:

1. 12:15:35: net localgroups administrator sarah.cole/add (mistyped command)

2. 12:16:40: net localgroup administrators sarah.cole /add (correct syntax, insufficient rights)

3. 14:01:35: secedit /configure (insufficient rights to modify security policy)

The proof is the absence of evidence: no Event ID 4732 (group change) and no Event ID 4704 (rights assignment) appear anywhere in the window. Both queries return empty. The account ran at Medium integrity throughout, and Windows correctly blocked every escalation path.

**KQL Query Used:**
```
SecurityEvent_CL
| where Computer contains "NL-WS01"
| where EventID in (4732, 4704)
```

### 🧬 Flag 16 – Operator Method

**Objective:**
Decide whether the attack is hands-on-keyboard activity or an automated script, based on the operator's mistakes.

**What to Hunt:**
Commands run through the beacon in SysmonProcess_CL, looking for wrong-OS commands, typos, retries and changes of approach

**Identified Activity**
The operator typed ls on Windows, then switched to dir. A group-modification command contained the typo localgroups. After the group commands failed, they moved from net to secedit /configure.

**Why It Matters:**
Three indicators confirm hands-on-keyboard operation:

1. Platform confusion: 'ls' is a Linux command, not available on Windows

2. Typographical error: 'localgroups' instead of 'localgroup'

3. Adaptive behaviour: switching from ls to dir, escalating from net to secedit after failure.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where CommandLine has "localgroups"
| project OriginalTime, User, Image, CommandLine, ParentImage
| order by OriginalTime asc
```

<img width="1212" alt="image" src="https://i.imgur.com/oO6KA8A.png" />


### 🧹 Flag 17 – Credential File

**Objective:**
The operator accesses a file containing stored credentials on the workstation. What is the filename?

**What to Hunt:**
File-reading commands such as type run through the beacon in SysmonProcess_CL, against user document paths, and file names that suggest stored credentials.

**Identified Activity:**
passwords.txt in \Users\sarah.cole\Documents\ was displayed with cmd /c type at 14:01:10 UTC, then taken with the Havoc download command at 14:02:17 UTC, both with the beacon (svchost1.exe) as the parent

**Why It Matters:**
The file passwords.txt sat in sarah.cole's Documents folder, containing stored credentials in plaintext. The operator displayed it with a type command at 14:01:10 and then used the Havoc download command to exfiltrate it at 14:02:17. Storing credentials in plaintext files is a common user behaviour that creates immediate value for any attacker who reaches a workstation.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and User has "sarah.cole"
| where CommandLine has "type "
| order by OriginalTime asc
| project OriginalTime, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/OofGlfJ.png" />


### 🧹 Flag 18 – Legitimate access

**Objective:**
Find when the legitimate user first opened the credential file, to separate normal use from the attacker's access

**What to Hunt:**
Every process that referenced passwords.txt in SysmonProcess_CL, in time order. The first row should be the user's own launch, with a normal parent such as explorer.exe, before the beacon's activity

**Identified Activity:**
Identified Activity: At 10:01:54 UTC, sarah.cole opened passwords.txt in notepad.exe with explorer.exe as the parent. The attacker's access came later, at 14:01:10 (type) and 14:02:17 (download), through the beacon's command chain.

**Why It Matters:**
At 10:01:54, sarah.cole opened passwords.txt in Notepad from explorer.exe. This is three minutes before the attacker's first logon at 10:04:22 and is clearly legitimate user activity: the parent process is explorer.exe (the desktop shell), not the beacon's command chain.

Distinguishing legitimate from malicious access to the same file is a critical triage skill. The process chain separates them cleanly:

Legitimate: explorer.exe -> notepad.exe (user double-clicked the file)
Malicious: svchost1.exe -> cmd.exe -> type command (beacon operator reading it).

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where CommandLine has "passwords.txt"
| order by OriginalTime asc
| extend TimeUTC = format_datetime(OriginalTime, "HH:mm:ss")
| project TimeUTC, User, Image, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/oejyLWr.png" />

### 🧹 Flag 19 – Exfiltration command

**Objective:**
Identify the C2 framework's built-in command used to transfer files from the victim machine to the attacker.

**What to Hunt:**
Process creation events in SysmonProcess_CL whose CommandLine contains a non-Windows command verb, with the beacon as the parent.

**Identified Activity:** 
Two download commands ran through the beacon:

14:02:17 UTC: download \Users\sarah.cole\Documents\passwords.txt
14:03:06 UTC: download \Users\sarah.cole\Documents\projects\vpn-access-notes.txt

**Why It Matters:**
WHY THIS MATTERS
The Havoc C2 framework's 'download' command transfers files from the compromised host to the operator's machine. Two download commands appear in the logs:

14:02:17: download passwords.txt
14:03:06: download vpn-access-notes.txt

The naming convention is from the attacker's perspective: 'download' means pulling a file from the victim, while 'upload' means pushing a file to the victim (as seen later with the persistence payload).

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where CommandLine contains "download"
| order by OriginalTime asc
| extend TimeUTC = format_datetime(OriginalTime, "HH:mm:ss")
| project TimeUTC, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/Hjspvo8.png" />

### 🧹 Flag 20 – Exfiltrated files

**Objective:**
Name the two files that left NL-WS01 through the C2 channel.

**What to Hunt:**
Every download command in SysmonProcess_CL with the beacon as the parent, reading the file path at the end of each command line.

**Identified Activity:**
passwords.txt at 14:02:17 UTC and vpn-access-notes.txt at 14:03:06 UTC, both pulled with Havoc's download command. Client-Contacts.csv and Board-Meeting-Oct2026.docx were only viewed

**Why It Matters:**
Two files were exfiltrated:

1. passwords.txt (14:02:17) containing stored credentials

2. vpn-access-notes.txt (14:03:06) containing VPN configuration or access details

Both files represent high-value targets: stolen credentials enable account takeover, and VPN access details could provide the attacker with a second entry point into the corporate network, bypassing the now-identified RDP exposure.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where CommandLine contains "download"
| order by OriginalTime asc
| extend TimeUTC = format_datetime(OriginalTime, "HH:mm:ss")
| project TimeUTC, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/UZr8ZAI.png" />


### 🧹 Flag 21 – Staging assessment

**Objective:**
Determine whether the operator compressed, copied or moved files into a package before exfiltrating them.

**What to Hunt:**
Archive utilities (zip, 7z, tar, rar, compress) and copy or move commands in SysmonProcess_CL, plus archive files created in SysmonFileCreate_CL around the exfiltration time.

**Identified Activity:**
No staging activity appears in the process creation logs. The operator sent passwords.txt (14:02:17 UTC) and vpn-access-notes.txt (14:03:06) directly from where they sat on disk, without compressing, encrypting or consolidating them first

**Why It Matters:**
No staging activity appears in the process creation logs. The operator sent each file directly from where it sat on disk, without compressing, encrypting, or consolidating them first. This is operationally simpler but less sophisticated: a more disciplined operator would stage files to reduce the number of transfers and avoid leaving access patterns across multiple directories.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01"
| where CommandLine has_any ("zip", "7z", "tar ", "rar", "compress", "Compress-Archive", "copy ", "xcopy", "robocopy", "move ", "makecab")
| order by OriginalTime asc
| project OriginalTime, User, Image, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/JcWbPfS.png" />


### 🧹 Flag 22 – Persistent beacon

**Objective:**
Identify the filename the operator gave the second, persistent copy of the beacon.

**What to Hunt:**
Files created by the beacon in SysmonFileCreate_CL, then the Run-key write in SysmonRegistryEvent_CL that points to one of them.

**Identified Activity:**
\Users\sarah.cole.NL-WS01\Pictures\picture-loader\imageloader.exe was created by svchost1.exe at 15:17:39 UTC. A Run value named image pointing to it was set by reg.exe at 15:19:16

**Why It Matters:**
The persistent beacon was created at 15:17:39 as imageloader.exe inside a newly created subdirectory. The name was chosen to blend with the Pictures folder: 'imageloader' suggests a legitimate image processing or thumbnail generation utility.

**KQL Query Used:**
```
SysmonRegistryEvent_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and TargetObject has "CurrentVersion\\Run"
| project OriginalTime, Image, TargetObject, Details
```
<img width="1212" alt="image" src="https://i.imgur.com/rbUOFjI.png" />

### 🧹 Flag 23 – Hiding directory

**Objective:**
Identify the new subdirectory the operator created to hold the persistent beacon.

**What to Hunt:**
A directory-creation command in SysmonProcess_CL that names the folder, then the first file written into it in SysmonFileCreate_CL.

**Identified Activity:**
At 15:17:05 UTC the operator ran mkdir \Users\sarah.cole.NL-WS01\Pictures\picture-loader. About 34 seconds later, at 15:17:39, imageloader.exe was created in the new folder, and the image Run key followed at 15:19:16

**Why It Matters:**
The operator created the folder at 15:17:05 with an explicit mkdir command: mkdir \Users\sarah.cole.NL-WS01\Pictures\picture-loader
Placing the beacon inside Pictures/picture-loader creates a plausible cover story: 'imageloader.exe' in a 'picture-loader' subfolder of Pictures looks like a legitimate image processing utility.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 16:00:00))
| where Computer contains "NL-WS01"
| where CommandLine contains "mkdir"
| project OriginalTime, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/wDyFHxJ.png" />


### 🧹 Flag 24 – Cleanup evidence

**Objective:**
Identify the intermediate file the operator deleted before deploying the final persistent copy.

**What to Hunt:**
Delete commands in SysmonProcess_CL with the beacon as the parent, matched against files created earlier in SysmonFileCreate_CL

**Identified Activity:**

The persistence workflow had three steps:

Upload: svchost.exe was copied to \Pictures\sishelper.exe (15:15:19 UTC), from a Havoc upload command that targeted AppData but landed in Pictures.
Delete: sishelper.exe was removed with del /f /q (15:15:54).
Redeploy: a new copy was placed in the dedicated picture-loader subfolder under a theme-matching name, imageloader.exe (15:17:39)

**Why It Matters:**
The rename and relocation suggest the operator decided 'sishelper.exe' was not convincing enough and chose a name that better matched the Pictures folder context.

**KQL Query Used:**
```
SysmonProcess_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 16:00:00))
| where Computer contains "NL-WS01"
| where CommandLine has_any ("del ", "erase", "Remove-Item", "sishelper")
| order by OriginalTime asc
| project OriginalTime, CommandLine, ParentImage
```
<img width="1212" alt="image" src="https://i.imgur.com/QxM6ahi.png" />


### 🧹 Flag 25 – Registry value

**Objective:**
Identify the registry value name the operator set under the Run key so the beacon starts automatically at the next logon.

**What to Hunt:**
Writes to the CurrentVersion\Run key in SysmonRegistryEvent_CL, reading the value name from the end of TargetObject and the data from Details.

**Identified Activity:**
At 15:19:16 UTC the operator wrote a registry value:

Key: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
Value: image
Data: \Users\sarah.cole.NL-WS01\Pictures\picture-loader\imageloader.exe

**Why It Matters:**
Windows launches every entry in a user's Run key at logon, so imageloader.exe starts again whenever sarah.cole signs in, with no admin rights needed because the key sits in her own hive. The name image continues the image theme and looks like a harmless viewer component. Deleting this single value breaks the persistence, though the running svchost1.exe and the files on disk still need to be removed.

**KQL Query Used:**
```
SysmonRegistryEvent_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and TargetObject has "CurrentVersion\\Run"
| project OriginalTime, Image, EventType, TargetObject, Details
```
<img width="1212" alt="image" src="https://i.imgur.com/8Xnzj3i.png" />


### 🧹 Flag 26 – Naming pattern

**Objective:**
Interpret what the matching names across the persistence artifacts say about how the operator works.

**What to Hunt:**
The names the operator chose for each persistence artifact, to see whether they share a theme: the folder, the subfolder, the executable and the registry value.

**Identified Activity:**
Four names carry the same image theme: the Pictures folder, the picture-loader subfolder (created by mkdir at 15:17:05 UTC), imageloader.exe (15:17:39) and the image Run value (15:19:16). The operator also deleted an earlier, less fitting name, sishelper.exe, before settling on these

**Why It Matters:**
The naming is unambiguously deliberate. It's a form of environmental blending: each name was chosen to look plausible within the context of a Pictures folder, so a cursory review of the directory or the registry might pass over these entries as legitimate image-management software. Because plausible names defeat casual inspection, detection has to rest on behaviour instead: who created the file (a beacon-parented process), where it runs from (a media folder), and who wrote the Run key (reg.exe).

**KQL Query Used:**
```
SysmonFileCreate_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 16:00:00))
| where Computer contains "NL-WS01" and Image has "svchost1"
| project OriginalTime, TargetFilename
```
<img width="1212" alt="image" src="https://i.imgur.com/yOnjhSA.png" />


### 🧹 Flag 27 – Lateral movement

**Objective:**
Determine whether the attacker tried to move from NL-WS01 to other internal machines.

**What to Hunt:**
Outbound connections from the beacon in SysmonNetwork_CL, flagging destinations in private ranges (10.x, 172.16-31.x, 192.168.x), especially on ports 445, 3389, 5985/5986, 135 and 22

**Identified Activity:**
All connections from PID 6468 went to the two external C2 addresses, 5.182.33.151 and 185.196.9.213, on port 80. No private-range destinations appear in the Sysmon network logs, and no scanning pattern or SMB, RDP or WinRM traffic shows up.

**Why It Matters:**
This is a significant finding for scoping: the compromise is contained to a single workstation. The attacker did not pivot to other machines, likely because they lacked administrative credentials after all three escalation attempts failed(net localgroup, the localgroups typo, and secedit).

**KQL Query Used:**
```
SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and Image endswith "svchost1.exe"
| extend Internal = ipv4_is_private(DestinationIp)
| summarize Connections=count() by DestinationIp, DestinationPort, Internal
```
<img width="1212" alt="image" src="https://i.imgur.com/mdeTGV8.png" />


### 🧹 Flag 28 – Root cause

**Objective:**
Identify the internet-reachable remote access service that let the attacker log in with a valid account.

**What to Hunt:**
Successful external logons (Event ID 4624) in SecurityEvent_CL, reading the LogonType. Type 10 is Remote Desktop. Then check for failed logons (4625) that would indicate guessing.

**Identified Activity:**
At 10:04:22 UTC, 187.15.135.77 made an NTLM network logon (type 3) from kali, then at 10:04:29 a type 10 logon to NL-WS01. No 4625 failures exist for sarah.cole. The attacker authenticated with valid credentials on the first attempt, over RDP.
The attacker logged in from 187.15.135.77 (external) at 10:04:22 UTC using sarah.cole's credentials, over RDP. The credentials were probably obtained through the Netflix-branded phishing email. The failure has two parts:

Infrastructure: RDP accessible from the internet without a VPN or gateway.
Credential: an employee password compromised, probably through phishing, and usable for work RDP access.

**Why It Matters:**
The root cause is RDP exposed to the internet. The attacker logged in from 187.15.135.77 (an external IP) using sarah.cole's credentials obtained through a phishing email. The two-part failure is:

1. Infrastructure: RDP accessible from the internet without VPN or gateway

2. Credential: employee password compromised through phishing and reused for work RDP access

Remediation priorities:

Remove direct internet RDP access, place it behind a VPN or Remote Desktop Gateway with MFA
Reset sarah.cole's credentials across all services
Enforce unique passwords and MFA for remote access

**KQL Query Used:**
```
SecurityEvent_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and EventID == 4624 and IpAddress == "187.15.135.77"
| project OriginalTime, LogonType, WorkstationName, AuthenticationPackageName
| order by OriginalTime asc
```
<img width="1212" alt="image" src="https://i.imgur.com/TneSIPx.png" />


### 🧹 Flag 29 – Threat status

**Objective:**
Decide whether the intrusion has been stopped by the end of the hunt window

**What to Hunt:**
The beacon's most recent connection per destination in SysmonNetwork_CL, the Run-key entry, and any response actions in the logs.

**Identified Activity:**
The threat is not contained at the close of the window:

C2 channel: active, with the last connection near the end of the window at about 16:46 UTC with svchost1.exe still connecting to 5.182.33.151  .
Persistence: the image Run key is still set, pointing to imageloader.exe.
Credentials: sarah.cole's password is still valid and not reset( Nothing in the logs shows isolation, process termination, removal of the persistence or credential resets).
RDP: still exposed to the internet.

**Why It Matters:**
Two independent footholds remain: the running beacon, and the Run key that restarts it at sarah.cole's next logon. Killing only the live process would not end the intrusion, because the persistence would bring it back, and removing only the registry value would leave the active beacon. Containment needs both, plus the exposure that started it. Immediate response actions required:

Isolate NL-WS01 from the network.
Remove the Run key and delete both beacon copies (svchost1.exe and imageloader.exe).
Delete the image Run value and the picture-loader folder.
Block the C2 domain egravy.com and the IPs at the perimeter(Block 5.182.33.151, 185.196.9.213, egravy.com and 187.15.135.77)
Reset sarah.cole's credentials across all services, and rotate everything in passwords.txt and the VPN access in vpn-access-notes.txt.
Close direct internet RDP access(Put RDP behind a VPN or gateway with MFA)

**KQL Query Used:**
```
SysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-15 10:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and Image endswith "svchost1.exe"
| summarize LastSeen=max(OriginalTime), Connections=count() by DestinationIp
```
<img width="1212" alt="image" src="https://i.imgur.com/s2u0HSo.png" />


### 🧹 Flag 30 – Priority Remediation

**Objective:**
Identify the single change to the host that would immediately break the operator's registry persistence

**What to Hunt:**
The Run-key write in SysmonRegistryEvent_CL, to get the exact key path and value name, since removing that entry removes the autostart.

**Activity Identified:**

At 15:19:16 UTC, reg.exe set HKU\S-1-5-21-3266493906-2664007299-890071716-1000\Software\Microsoft\Windows\CurrentVersion\Run\image to \Users\sarah.cole.NL-WS01\Pictures\picture-loader\imageloader.exe. This is the only persistence mechanism in the logs. The fix to delete it:
reg delete "HKU\S-1-5-21-3266493906-2664007299-890071716-1000\Software\Microsoft\Windows\CurrentVersion\Run" /v image /f

**Why It Matters:**
The immediate remediation is to delete the registry value(Delete the image Run registry value):

reg delete "HKU\S-1-5-21-3266493906-2664007299-890071716-1000\Software\Microsoft\Windows\CurrentVersion\Run" /v image /f

This prevents imageloader.exe from launching at logon, but it's a first-response action, not full remediation. However, the beacon file itself (imageloader.exe in Pictures\picture-loader) must also be removed, along with the original svchost1.exe in Downloads, to fully clean the host. (Without the Run value, Windows has nothing to launch at logon, so imageloader.exe won't start again after a logoff or reboot. This only breaks persistence. The running svchost1.exe beacon keeps going until it's killed, and the files remain on disk, so isolate the host and end both processes as well. Deleting imageloader.exe would also stop the key from working, but the registry value is the cleaner single change, and the file should be removed afterwards)

This is a first-response action, not full remediation. Complete incident response includes:

Network isolation
A Full disk forensic image, taken before cleanup so the evidence is preserved
A Credential reset for sarah.cole.
A Review of all files accessed (passwords.txt, vpn-access-notes.txt) for downstream exposure
A Perimeter block for egravy.com, 185.196.9.213 and 5.182.33.151

**KQL Query Used:**
```
SysmonRegistryEvent_CL
| where OriginalTime between (datetime(2026-10-15 15:00:00) .. datetime(2026-10-15 17:00:00))
| where Computer contains "NL-WS01" and TargetObject has "CurrentVersion\\Run"
| project OriginalTime, Image, TargetObject, Details
```
<img width="1212" alt="image" src="https://i.imgur.com/AbtWluV.png" />


---

## 🔍 Timeline of Events

| **Timestamp (UTC)**                | **Event**                                                         | **Device**  | **Details**                                                      |
| ---------------------------------- | ----------------------------------------------------------------- | ----------- | ---------------------------------------------------------------- |
| **2026-10-15 10:01:54**            | Legitimate user opens passwords.txt                           | NL-WS01  | notepad.exe launched from explorer.exe as sarah.cole (baseline normal use)                           |
| **2026-10-15 10:04:22**           | Attacker network logon from kali                               | NL-WS01   | `Type 3 NTLM logon from 187.15.135.77, no prior failed logons (4625) |
| **2026-10-15 10:04:29**            | RDP logon from the attacker's IP                              | NL-WS01   | Type 10 logon using valid sarah.cole credentials over internet-exposed RDP            |
| **2026-10-15 10:07:52**            | Beacon process created                                        | NL-WS01   | Downloads\svchost1.exe (PID 6468, session 2) launched by msedge.exe                             |
| **2026-10-15 10:07:54**            | First C2 contact                                              | NL-WS01  |  egravy.com resolved to 5.182.33.151 and 185.196.9.213, HTTP on port 80                          |
| **2026-10-15 12:16**            | Escalation attempt: group modification                           | NL-WS01   | net localgroup administrators sarah.cole /add, failed (no 4732 logged)`                   |
| **2026-10-15 12:20 – 12:25**       | Operator mistakes and corrections                             | NL-WS01   | ls typed on Windows, then dir; the localgroups typo also falls in the operator's session          |
| **2026-10-15 14:00 – 14:04**            |Files read through the beacon                           | NL-WS01   | type on vpn-access-notes.txt, passwords.txt (14:01:10), Client-Contacts.csv and Board-Meeting-Oct2026.docx                                |
| **2026-10-15 14:01**            | Escalation attempt: security policy import                      | NL-WS01 | secedit /configure ... /areas USER_RIGHTS, failed (no 4704 logged)   |
| **2026-10-15 14:02:17** | Credential file exfiltrated                                             | NL-WS01 | Havoc download of Documents\passwords.txt                                           |
| **2026-10-15 14:03:06**            | VPN notes exfiltrated                    | NL-WS01 | Havoc download of Documents\projects\vpn-access-notes.txt                                |
| **2026-10-15 15:14:41**            | Second Havoc payload uploaded                          | NL-WS01 | upload /home/kali/havoc/load/svchost.exe, targeting AppData\sishelper.exe|
| **2026-10-15 15:15:19**            | sishelper.exe appears                      | NL-WS01 | Created in Pictures by svchost1.exe   |
| **2026-10-15 15:15:54** | Intermediate file deleted    | NL-WS01 | del /f /q ...\Pictures\sishelper.exe, verified with dir at 15:16:24                                           |
| **2026-10-15 15:17:05**            | Hiding directory created                    | NL-WS01 | mkdir ...\Pictures\picture-loader                                |
| **2025-06-18 10:52:59**            | PowerShell downgrade to v2 for evasion                            | centralsrvr | Likely to disable ScriptBlock/AMSI logging                       |
| **2026-10-15 15:17:39**            | Persistent beacon dropped`                      | NL-WS01 | Pictures\picture-loader\imageloader.exe    |
| **2026-10-15 15:19:16** | Registry persistence established    | NL-WS01 | reg.exe set HKCU\...\Run\image to imageloader.exe                                         |
| **2026-10-15 16:46:33**            | Last C2 connection in the window                    | NL-WS01 | Beacon still active to 5.182.33.151, so the threat is not contained                              |
                                            

---

## 🧩 MITRE ATT&CK Mapping

| **Flag/Event**                       | **Tactic** (TA#)                | **Technique** (T#)                                      | **Details**                                                         |
| ------------------------------------ | ------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------- |
| **Web Protocol Communication**     | Command and Control (TA0011)      | T1071.001 – Application Layer Protocol: Web Protocols    | Use of HTTP/HTTPS communication to facilitate command-and-control activities.|
| **Malicious File Execution**       | Execution (TA0002)              | T1204.002 – User Execution: Malicious File           | Execution of a malicious file through user interaction.|
| **File Masquerading**            | Defense Evasion (TA0005)             | T1036.005 – Match legitimate Name or Location     | Disguising malicious files suing legitimate filenames or directory locations to evade detection.|
| **Valid Account Abuse**           | Initial Access(TA0001), Persistence (TA003), Privilege Escalation(TA0004), Defense Evasion(TA0005)| T1078 – Valid Accounts      | Abuse of legitimate account credentials to gain or maintain unauthorized access.               |
| **File and Directory Discovery** | Discovery (TA0007)              | T1083- File and Directory Discovery  | Enumeration of files and directories to identify potentially sensitive information   |
| **Account Manipulation**          | Persistence (TA0003) , Privilege Escalation(TA0004)            | T1098 – Account Manipulation  | Modification of existing accounts or permissions to maintain or elevate access.                   |
| **Windows Command Shell Execution**                     | Execution (TA0002)        | T1059.003 – Windows Command Shell          | use of the Windows command shell to execute commands on the targeted system.  |
| **Credential Discovery in Files**             | Credential Access (TA0006)            | T1552.001 – Unsecured Credentials: Credentials in Files                          | Identification of credentials stored insecurely within files.                         |
| **Data Exfiltration via C2**          |Exfiltration (TA0010)| T1041 – Exfiltration over C2 Channel          | Transfer of collected information through an established command-and control channel.                    |
| **Data Staging**    |Collection (TA0009)       | T1074 – Data Staged       | Collection and consolidation of information in preparation for exfiltration.     |
| **File Deletion**           | Defense Evasion (TA0005)             | T1070.004 – Indicator Removal: File Deletion              | Removal of files and attack-related artifacts to conceal malicious activity.           |
| **Registry Run Key Persistence**   | Persistence(TA0003), Privilege Escalation (TA0004)           | T1547.001 – Boot or Logon Autostart Execution: Registry Run Keys/ Startup Folder      | Establishment of persistence through automatic execution during system startup or user logon                            |
| **Remote Service Abuse**             | Lateral Movement (TA0008)        | T1021- Remote Services | Use of remote services to access additional systems within the targeted environments                 |


---

## 💠 Diamond Model Summary

| **Feature**        | **Details**                                                                                                                                                                                                                              |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Adversary**      | - Likely a hands-on-keyboard threat actor or red team simulation using stealthy, multi-stage execution.<br>- Demonstrated knowledge of LOLBins, evasion tactics, and lateral movement.                                                   |
| **Infrastructure** | - External command & control via cloud services: `drive.google.com`, `dropbox.com`, `pastebin.com`, `104.22.69.199`.<br>- Delivery and execution through living-off-the-land binaries (`bitsadmin.exe`, `mshta.exe`, `wevtutil.exe`).    |
| **Capability**     | - PowerShell scripts with execution policy bypass and version downgrade for AMSI evasion.<br>- Recon tools (`net group`), ADS payloads, scheduled tasks, and registry persistence.<br>- Data exfiltration over alternative web channels. |
| **Victim**         | - Initial: `michaelvm` (entry point)<br>- Lateral: `centralsrvr`<br>- Targeted files: `QuarterlyCryptoHoldings.docx` on both machines<br>- Sensitive folder paths and scheduled tasks abused for persistence and access.                 |
---
## 💡 Key Relationships:
- Adversary used capability (PowerShell, LOLBins, recon, persistence) on victim (michaelvm, then centralsrvr)

- Adversary leveraged infrastructure (public cloud services + native tools) to exfiltrate data

- Capability enabled movement from initial compromise to expansion and cleanup

---

## ✅ Conclusion

The Wrong Shell threat scenario exposed a hands-on-keyboard intrusion that began with stolen credentials and internet-exposed RDP and ended in the theft of credential files. The adversary used a Havoc C2 beacon disguised as svchost1.exe, native Windows tools (cmd.exe, reg.exe, secedit.exe), and image-themed names to blend in. They tried twice to gain administrator rights, failed, and fell back on user-level persistence through a registry Run key. The operator's own mistakes, a Linux ls on Windows and a localgroups typo, showed that a person was typing live from a Kali host.

The attacker logged in as sarah.cole from 187.15.135.77 with no failed attempts, ran the beacon from a browser download, and beaconed to egravy.com (5.182.33.151, 185.196.9.213) over plain HTTP. They read four files and exfiltrated two with Havoc's download command: passwords.txt and vpn-access-notes.txt. They then deployed a second beacon, imageloader.exe, in a new Pictures\picture-loader folder, deleted an earlier attempt (sishelper.exe), and set an image Run key so it survives a reboot.

We found no lateral movement or staging, so the observed impact is one workstation and the stolen credentials. The intrusion shows how one phished password, an exposed RDP service and plaintext credentials can combine, and that behaviour-based detection catches what lookalike names hide.

---

## 🧠 Lessons Learned

- **Initial Access Often Mimics Legitimate Use**

The attacker logged in with sarah.cole's valid password on the first attempt, with no failed logons. A successful external RDP logon from an unknown workstation name (kali) should raise alerts even when authentication looks routine.

- **Masquerading Hides in Plain Sight**

A beacon named svchost1.exe ran from the Downloads folder in session 2 as a standard user. Names are easy to fake, so alert on path, parent process and session instead.

- **Exposed Remote Access Is a Single Point of Failure**

RDP reachable from the internet with password-only authentication meant one stolen credential was enough. A VPN or gateway with MFA would have blocked the login.

- **Plaintext Credentials Multiply the Damage**

Passwords.txt and vpn-access-notes.txt gave the attacker credentials and access details in one place. Both were exfiltrated within a minute of being read.

- **Native Tools Are Enough for an Operator**

cmd.exe, reg.exe and secedit.exe covered discovery, escalation attempts and persistence with no extra malware. Alert on secedit /configure and net localgroup ... /add run by standard users.

- **Persistence Can Work Without Admin Rights**

Both escalation attempts failed, so the operator used a per-user Run key and image-themed names (picture-loader, imageloader.exe, image). Standard-user persistence still survives a reboot.

- **Operator Mistakes Are Detection Opportunities**

A Linux ls on Windows and a localgroups typo proved a human was typing live. Non-Windows commands in cmd /c lines are worth alerting on.

- **Cleanup Leaves Traces**

The operator deleted sishelper.exe and checked it with dir, but the creation event, del command and upload path still showed what happened. Absence from disk does not mean absence from the logs.

- **Containment Needs Every Foothold Removed**

The live beacon, the Run key and the stolen credentials all had to be dealt with. At the end of the window none had been, so the threat was not contained.

---

## 🛡 Remedial Actions
1. **Isolate the Host First**

Isolate NL-WS01 from the network and capture a memory and disk image before cleanup, so the beacon and its evidence are preserved.

2. **Kill and Remove Both Beacons**

End svchost1.exe and imageloader.exe, then delete Downloads\svchost1.exe and the Pictures\picture-loader folder. Check for leftovers of sishelper.exe.

3. **Break the Persistence**

Delete the image value under sarah.cole's Run key so imageloader.exe can't relaunch at logon. Then sweep for other autostart entries, scheduled tasks and services.

4. **Block the Attacker's Infrastructure**

Block egravy.com, 5.182.33.151 and 185.196.9.213 at DNS and the perimeter, and block the RDP source 187.15.135.77.

5. **Reset Credentials Broadly**

Reset sarah.cole's password and revoke her sessions. Rotate every credential in passwords.txt, since the file was exfiltrated.

6. **Close the Exposed Remote Access Path**

Take RDP off the internet and put it behind a VPN or Remote Desktop Gateway with MFA, enforced for all remote access.

7. **Remove Plaintext Credential Storage**

Move stored passwords into a password manager and train users not to keep credentials in documents.







