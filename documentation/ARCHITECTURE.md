# Lab Architecture

```mermaid
flowchart LR
    A[Windows 10 test workstation<br/>Nmap / PowerShell] -->|Management tests over ether10| B[MikroTik RB2011UiAS<br/>RouterOS 6.47.10]
    B -->|Syslog UDP 514| C[Python syslog relay<br/>Africa/Lagos UTC+01:00]
    C -->|Forwarded events TCP 1514| D[Splunk Enterprise]
    D --> E[Splunk SPL detections]
    E --> F[MikroTik Management Access Monitoring dashboard]
```

## Data path

1. The Windows test workstation performs authorised Nmap and PowerShell connectivity checks against the practice router.
2. The router emits firewall and management-related syslog events.
3. The Python relay listens on UDP 514 and forwards events to the Splunk receiving endpoint on TCP 1514.
4. Splunk indexes events under host `MikroTik`, with the observed source label `tcp:1514`.
5. Searches extract source IP, destination IP, destination port, protocol, and event counts for dashboard panels.
