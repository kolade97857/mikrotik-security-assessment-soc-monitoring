# Nmap Baseline and Final Results

## Scan method

The same set of TCP ports was assessed with Nmap service detection:

```powershell
nmap -sT -sV --version-light -p 21,22,23,80,443,8728,8729,8291 <router-management-ip>
```

The final scan was saved as `mikrotik-final-scan.txt`. The baseline output was saved locally as `mikrotik-baseline.txt`.

## Results

| Port | Service | Baseline | Final |
|---:|---|---|---|
| 21 | FTP | Open | Filtered |
| 22 | SSH | Open | Open (`tcpwrapped`) |
| 23 | Telnet | Open | Filtered |
| 80 | HTTP | Open | Filtered |
| 443 | HTTPS | Closed | Filtered |
| 8291 | WinBox | Open | Open |
| 8728 | RouterOS API | Open | Filtered |
| 8729 | RouterOS API-SSL | Open | Filtered |

## Interpretation

Filtered means Nmap did not receive a response that allowed it to determine whether the port was open or closed; a firewall or packet filter commonly causes this state. It is not the same as a service being uninstalled. The final PowerShell checks confirmed TCP reachability on ports 22 and 8291 and failure on port 4444.

The baseline and final scan were run against the same practice router, but the management IP changed during the lab from the earlier isolated subnet to the final `192.168.137.2` address. The comparison therefore focuses on port/service states, not a fixed IP address.
