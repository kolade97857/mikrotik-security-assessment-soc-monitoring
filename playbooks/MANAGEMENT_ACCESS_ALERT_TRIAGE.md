# Management Access Alert Triage Playbook

## Purpose

Provide a repeatable first-response workflow when Splunk surfaces repeated SSH/WinBox attempts, a connection burst, or multi-port activity against the MikroTik practice router.

## 1. Validate the alert

- Confirm the event time and timezone.
- Identify the source and destination IPs.
- Identify destination ports and protocol.
- Review raw events and the RouterOS log prefix.
- Check whether the source is an approved administrator or a known lab test host.

## 2. Establish context

- Compare the source IP with the current authorised management allow-list.
- Check whether activity aligns with a planned Nmap or PowerShell validation.
- Review the number of attempts, distinct destination ports, and time window.
- Look for activity outside the approved lab window.

## 3. Assess and contain

For this practice lab, do not automatically block a source solely because a threshold was crossed. First confirm the source and scope. If activity is unexpected, preserve the raw events and consult the router owner/mentor before changing access rules.

## 4. Document

Record:
- Alert/search name.
- Time range and timezone.
- Source and destination.
- Ports and protocol.
- Attempt count and unique-port count.
- Relevant raw events.
- Whether activity was authorised lab testing.
- Actions taken and outcome.

## 5. Close

Classify as authorised test activity, benign administration, or suspicious/unconfirmed activity. Tune detection thresholds only after reviewing normal traffic.
