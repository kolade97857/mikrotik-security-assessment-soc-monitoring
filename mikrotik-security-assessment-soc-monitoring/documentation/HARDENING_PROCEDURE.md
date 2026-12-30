# Router Hardening Procedure

## Pre-change safety

- Confirm the practice router is within the mentor-authorised scope.
- Create and retain a pre-hardening binary backup locally.
- Preserve MAC WinBox recovery access while changing the management path.
- Use RouterOS Safe Mode during firewall edits.
- Keep a known-good management connection open and verify a fresh session before committing.

## Service changes

In WinBox, open **IP → Services** and apply the following changes:

| Service | Port | Change |
|---|---:|---|
| FTP | 21 | Disable |
| SSH | 22 | Retain; restrict source address |
| Telnet | 23 | Disable |
| WWW | 80 | Disable |
| WWW-SSL | 443 | Leave disabled |
| WinBox | 8291 | Retain; restrict source address |
| API | 8728 | Disable |
| API-SSL | 8729 | Disable |

The source allow-list was updated during the lab as the management workstation's addressing changed. The final connectivity tests were performed from `192.168.137.1` to `192.168.137.2`.

## Input firewall policy

The final filter list included:

- Established/related accept.
- Explicit management allow rules for SSH and WinBox through `ether10`.
- Invalid connection-state drop.
- Explicit ICMP allowance for the configured lab management source.
- Logging rules for selected management/service and test-port activity.
- Final catch-all input drop named `LAB-DEFAULT-DROP`.

The final drop rule applies to traffic destined for the router (input chain). It does not itself block forwarded traffic passing through the router.

## Verification

- Fresh WinBox login succeeded.
- `Test-NetConnection 192.168.137.2 -Port 22` returned `TcpTestSucceeded : True`.
- `Test-NetConnection 192.168.137.2 -Port 8291` returned `TcpTestSucceeded : True`.
- `Test-NetConnection 192.168.137.2 -Port 4444` returned `TcpTestSucceeded : False`.
- Ping did not receive replies after the final input policy. This was recorded rather than treated as a failed TCP management test.

## Commit

After the permitted management path was verified, Safe Mode was turned off to commit the firewall configuration.
