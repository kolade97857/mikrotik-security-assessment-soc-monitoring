# MikroTik Security Assessment & SOC Monitoring Lab

A hands-on security assessment and defensive monitoring project using a MikroTik RB2011UiAS router, RouterOS, Nmap, a lightweight Python syslog relay, and Splunk Enterprise.

> **Lab scope:** The router used for this exercise was a borrowed practice device for which the owner/mentor explicitly authorised testing and configuration changes. This repository documents the isolated practice-router work only. It does not claim authorisation to test any production school or organisational network.

## Project goals

- Establish a security baseline for a MikroTik router.
- Identify reachable management and service ports from an authorised test workstation.
- Reduce the router's exposed management surface by disabling unnecessary services and restricting management access.
- Apply an input-chain firewall policy with explicit permitted traffic and a final default-drop rule.
- Forward router syslog events to Splunk through a Python relay.
- Build Splunk searches and a dashboard to investigate management connection attempts, repeated connections, and multi-port activity.
- Validate the hardening changes with a second Nmap scan and connectivity checks.

## Lab environment

| Component | Details |
|---|---|
| Router | MikroTik RB2011UiAS |
| RouterOS | 6.47.10 Long-term |
| Test workstation | Windows 10 laptop |
| Network interface used for router management | `ether10` |
| Final test workstation address | `192.168.137.1` |
| Final router address used for verification | `192.168.137.2` |
| Earlier dedicated management subnet | `192.168.88.0/24` |
| Log analysis | Splunk Enterprise |
| Syslog relay | Python script, UDP 514 listener |
| Splunk receiving endpoint shown in lab | TCP 1514 |
| Relay timezone setting | Africa/Lagos (UTC+01:00) |
| Port/service assessment | Nmap |

The management addressing changed during troubleshooting. Earlier tests used `192.168.88.2` to reach `192.168.88.1`; the final verification screenshots show the workstation at `192.168.137.1` and router at `192.168.137.2`. Treat the IP addresses as lab-specific, not as permanent device addresses.

## Architecture

```mermaid
flowchart LR
    A[Windows 10 test workstation<br/>Nmap and PowerShell] -->|Authorised management tests<br/>ether10| B[MikroTik RB2011UiAS<br/>RouterOS 6.47.10]
    B -->|Syslog UDP 514| C[Python syslog relay<br/>Africa/Lagos timezone]
    C -->|Forwarded events TCP 1514| D[Splunk Enterprise]
    D --> E[Searches and field extraction]
    E --> F[MikroTik Management Access Monitoring dashboard]
```

## Work performed

### 1. Baseline assessment

The initial service scan identified the following states on the router's management interface:

| Port | Service | Baseline state |
|---:|---|---|
| 21 | FTP | Open |
| 22 | SSH | Open |
| 23 | Telnet | Open |
| 80 | HTTP | Open |
| 443 | HTTPS | Closed |
| 8291 | WinBox | Open |
| 8728 | RouterOS API | Open |
| 8729 | RouterOS API-SSL | Open |

The baseline scan was saved locally as `mikrotik-baseline.txt`. The original target address was from the earlier isolated management subnet. The final scan was run after the management addressing changed, so the comparison is based on the same router and the same tested TCP ports, not on an unchanged IP address.

### 2. Service hardening

The following service changes were made in IP → Services:

- Disabled FTP (21).
- Disabled Telnet (23).
- Disabled HTTP/WWW (80).
- Disabled RouterOS API (8728).
- Disabled RouterOS API-SSL (8729).
- Restricted SSH (22) and WinBox (8291) to the authorised management source address(es) used in the lab.
- HTTPS remained disabled.

A binary RouterOS backup was created before hardening and retained locally. It is intentionally not included in this public repository because router backups can contain sensitive configuration data.

### 3. Firewall policy

The input chain was configured to protect traffic destined for the router itself. The implemented policy included:

1. Accept established and related connections.
2. Permit authorised management traffic on SSH and WinBox through the designated management interface.
3. Drop invalid connection-state traffic.
4. Permit the required ICMP management test traffic from the authorised lab source.
5. Log selected management/service test attempts with lab-specific prefixes.
6. Drop all other traffic reaching the router through the final `LAB-DEFAULT-DROP` rule.

The final catch-all rule is in the input chain. It protects the router control plane; it does **not** by itself block ordinary traffic being forwarded through the router. Existing rule order was reviewed, Safe Mode was used during configuration, connectivity was tested, and the changes were committed after a fresh WinBox login succeeded.

### 4. Syslog forwarding and Splunk

A Python relay was run on the Windows workstation. The console confirmed:

- The relay was listening on UDP port 514.
- The Splunk destination was configured as `192.168.0.137:1514`.
- The relay timezone was set to `Africa/Lagos (UTC+01:00)`.

Splunk showed events with host `MikroTik` and source `tcp:1514`. The raw router messages contained firewall input-chain activity, including TCP SYN attempts and the destination port. The relay script itself is not included because the original source file was not supplied as a file attachment; only its operation was evidenced in the screenshots.

### 5. Detection dashboard

The Splunk dashboard was titled **MikroTik Management Access Monitoring**. The screenshots show panels for:

- Management port connection attempts.
- Multi-service management-port activity.
- Five-minute management connection bursts.
- Firewall connection attempts by source.
- Potential multi-port scanning.
- Repeated management connection activity.

The lab generated controlled connection attempts to validate the searches. For example, the dashboard displayed activity from `192.168.137.1` to `192.168.137.2` involving ports 22, 8291, and a test port 4444. These are controlled lab observations and should not be described as a confirmed external attack.

## Final validation

The final Nmap scan reported:

| Port | Service | Final state |
|---:|---|---|
| 21 | FTP | Filtered |
| 22 | SSH | Open (`tcpwrapped` fingerprint) |
| 23 | Telnet | Filtered |
| 80 | HTTP | Filtered |
| 443 | HTTPS | Filtered |
| 8291 | WinBox | Open |
| 8728 | RouterOS API | Filtered |
| 8729 | RouterOS API-SSL | Filtered |

PowerShell validation returned `TcpTestSucceeded : True` for TCP/22 and TCP/8291. A test to TCP/4444 returned `False`. Ping to the router did not receive replies after the default-drop policy was applied; this is consistent with ICMP not being permitted from the final test source at that stage. The successful TCP tests are the relevant management-access checks.

**Interpretation:** The final scan shows that the previously open FTP, Telnet, HTTP, API, and API-SSL ports were no longer reachable from the test workstation. SSH and WinBox remained reachable for administration. Nmap's `tcpwrapped` label on port 22 is a service-detection fingerprint result; the successful PowerShell TCP test confirms that the port was reachable, but does not by itself prove a complete SSH authentication session.

## Reusable Splunk searches

The searches below use `index=*` as a portable starting point because the lab's specific index name was not established in the screenshots. Replace it with the actual index if you later confirm one. They extract the source/destination tuple from the raw RouterOS message format seen in this lab.

### Extract connection fields

```spl
index=* host="MikroTik" source="tcp:1514"
| rex field=_raw "proto (?<protocol>TCP|UDP) \((?<tcp_flags>[^)]+)\), (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<src_port>\d+)->(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<dest_port>\d+)"
| eval dest_port=tonumber(dest_port), src_port=tonumber(src_port)
```

### Management port attempts

```spl
index=* host="MikroTik" source="tcp:1514"
| rex field=_raw "proto (?<protocol>TCP|UDP) \((?<tcp_flags>[^)]+)\), (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<src_port>\d+)->(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<dest_port>\d+)"
| where dest_port IN (22,8291)
| stats count AS attempts by src_ip dest_ip dest_port protocol
| sort - attempts
```

### Potential multi-port activity

```spl
index=* host="MikroTik" source="tcp:1514"
| rex field=_raw "proto (?<protocol>TCP|UDP) \((?<tcp_flags>[^)]+)\), (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<src_port>\d+)->(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<dest_port>\d+)"
| stats count AS attempts dc(dest_port) AS unique_ports values(dest_port) AS scanned_ports by src_ip dest_ip
| where unique_ports >= 3
| sort - attempts
```

### Five-minute connection bursts

```spl
index=* host="MikroTik" source="tcp:1514"
| rex field=_raw "proto (?<protocol>TCP|UDP) \((?<tcp_flags>[^)]+)\), (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<src_port>\d+)->(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<dest_port>\d+)"
| bin _time span=5m
| stats count AS attempts by _time src_ip dest_ip dest_port
| where attempts >= 5
| sort - _time
```

### Test-port 4444 activity

```spl
index=* host="MikroTik" source="tcp:1514"
| rex field=_raw "proto (?<protocol>TCP|UDP) \((?<tcp_flags>[^)]+)\), (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<src_port>\d+)->(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3}):(?<dest_port>\d+)"
| where dest_port=4444
| stats count AS attempts values(tcp_flags) AS observed_flags by src_ip dest_ip dest_port
```

These are starter searches based on the observed raw message format. Field extraction should be validated against the actual events in the target Splunk index before using the searches as production detections.

## Findings and recommendations

| Finding | Evidence | Recommendation |
|---|---|---|
| Unnecessary management services were initially reachable | Baseline Nmap scan | Keep FTP, Telnet, HTTP, and unused API services disabled. |
| Router management ports need tight source restrictions | SSH and WinBox were retained for administration | Limit management to a dedicated admin subnet or VPN and named admin hosts. |
| Router input traffic needs an explicit default-deny policy | Input-chain rules and final Nmap scan | Maintain an allow-list-first input policy and review rule order after every change. |
| Repeated connection attempts can be surfaced centrally | Splunk management-port and burst panels | Tune thresholds against normal administrative activity to reduce false positives. |
| Syslog timestamps require consistent time configuration | Router/relay time troubleshooting and timezone configuration | Configure reliable time synchronisation on the router and Splunk/relay hosts; document timezone handling. |
| Router logs are forwarded through a workstation relay | Python relay console and Splunk source `tcp:1514` | For a longer-lived deployment, use a monitored, resilient log collector and protect the transport. |

## Limitations

- The exercise was conducted against one borrowed practice router and one test workstation.
- The final Nmap scan was performed from the lab management workstation; it does not establish internet exposure or reachability from other networks.
- The dashboard data reflects controlled test traffic, not a confirmed real-world intrusion.
- The screenshots establish event receipt and dashboard output, but the exact Splunk index and the complete Python relay source were not supplied as files.
- IPv6 was disabled on the router during this exercise; this project therefore documents IPv4 testing only.
- No production school-network testing is claimed.

## Repository layout

```text
.
├── README.md
├── documentation/
│   ├── TECHNICAL_REPORT.md
│   ├── ARCHITECTURE.md
│   ├── HARDENING_PROCEDURE.md
│   └── FINDINGS_AND_RECOMMENDATIONS.md
├── investigations/
│   ├── BASELINE_AND_FINAL_NMAP.md
│   └── SPLUNK_DETECTION_NOTES.md
├── configs/
│   ├── detection-searches/
│   │   └── mikrotik_detection_searches.spl
│   └── sample-configurations/
│       └── README.md
├── playbooks/
│   └── MANAGEMENT_ACCESS_ALERT_TRIAGE.md
└── evidence/
    ├── 01-baseline-assessment/
    ├── 02-router-hardening/
    ├── 03-firewall-validation/
    ├── 04-syslog-forwarding/
    └── 05-splunk-dashboard/
```

## Safe publication checklist

- Do not publish the router binary backup.
- Do not publish passwords, API tokens, private keys, or account details.
- Review screenshots for MAC addresses, serial numbers, usernames, public IPs, and organisation identifiers.
- Replace lab addresses if you prefer not to disclose your private addressing scheme.
- Do not describe controlled test traffic as a real compromise.
- Review the repository's Changes tab in GitHub Desktop before committing and publishing.

## Project outcome

This lab demonstrates a complete small-scale security workflow: baseline assessment, attack-surface reduction, firewall hardening, centralised log forwarding, SIEM-based visibility, detection validation, and post-change verification. It combines practical network security administration with SOC monitoring and investigation.
