# Splunk Detection Notes

## Ingestion evidence

- Relay listener: UDP 514.
- Splunk destination shown in relay console: `192.168.0.137:1514`.
- Splunk source shown in events: `tcp:1514`.
- Host shown in Splunk: `MikroTik`.
- Relay timezone: Africa/Lagos (UTC+01:00).

## Observed dashboard panels

1. Management Port Connection Attempts.
2. Multi-Service Management Port Detection.
3. Five-Minute Management Connection Bursts.
4. Firewall Connection Attempts by Source.
5. Potential Multi-Port Scanning Detection.
6. Repeated Management Connection Detection.

## Lab validation observations

The dashboard showed test traffic from `192.168.137.1` to `192.168.137.2`. Observed ports included 22 (SSH), 8291 (WinBox), and 4444 (test port). One multi-port panel displayed 64 attempts across three distinct destination ports. Counts are point-in-time lab observations and should not be treated as universal detection thresholds.

## Important tuning note

The SPL examples in `configs/detection-searches/mikrotik_detection_searches.spl` use a broad `index=*` search because the index name was not confirmed in the evidence. Replace this with the actual index after checking the Splunk deployment. Validate extraction against current raw events before enabling alerts.
