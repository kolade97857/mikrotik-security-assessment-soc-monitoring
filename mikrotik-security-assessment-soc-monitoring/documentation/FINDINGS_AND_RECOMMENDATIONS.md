# Findings and Recommendations

| ID | Finding | Evidence | Recommendation | Status |
|---|---|---|---|---|
| F-01 | Unnecessary services were reachable during baseline assessment. | Baseline Nmap result: ports 21, 23, 80, 8728, 8729 open. | Disable unused services and verify from the management workstation. | Remediated |
| F-02 | Router management interfaces required source restrictions. | SSH/WinBox service configuration and final connectivity checks. | Restrict management to an authorised management host/subnet or VPN. | Applied in lab |
| F-03 | Router input traffic needed an explicit default-deny policy. | Filter-rule overview and final Nmap result. | Retain ordered allow rules and final `LAB-DEFAULT-DROP`. | Applied in lab |
| F-04 | Repeated management attempts and multi-port activity require visibility. | Splunk dashboard panels and controlled test events. | Maintain tuned SPL detections and review alerts. | Demonstrated |
| F-05 | Event time alignment needed attention. | Relay configured for Africa/Lagos UTC+01:00; earlier clock troubleshooting. | Configure NTP and document time source/timezone consistently. | Recommendation |
| F-06 | Relay is a workstation-hosted component. | Python relay console and Splunk source `tcp:1514`. | Monitor relay availability and consider a resilient collector. | Recommendation |
