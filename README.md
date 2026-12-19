# Modular Threat Detection Engine

**Engineered by Sohail Khan | SOC Analyst**

A local, Windows-focused defensive endpoint monitoring application built with Python and CustomTkinter.

## Install

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Run:

```bash
python -m pip install -r requirements.txt
python main.py
```

For broader process and connection visibility, run the application with appropriate permissions on a computer you own or are authorized to monitor.

## Current telemetry scope

- New process starts (PID, parent PID, user, executable and command line when accessible).
- Newly observed outbound network connections (owning PID, remote IP and port when accessible).
- Local SQLite event and alert history.
- Five explainable voters: rule matching, behavior heuristics, process/network event correlation, local baseline and local trust/block lists.
- Majority classification: MALICIOUS, LEGITIMATE or UNDETERMINED.
- JSON rule import, enable/disable, remove and export.
- CSV event and alert exports.
- Scrollable pages with vertical and horizontal scrollbars.

## Detection rule format

See `detection_rules/example_powershell_rule.json`.

Supported condition keys:
- `process_name`: string or list of process names.
- `event_type`: string or list (for example `process_start`, `network_connection`).
- `command_contains`: string or list of substrings.
- `command_regex`: regular expression.
- `executable_contains`: substring of executable path.
- `remote_ip`: string or list of IP addresses.
- `min_remote_port`: minimum remote port number.

A rule is a pattern detector, not a verdict of proven compromise. Import only rules from sources you trust and test them before operational use.

## Important limitations

This is a practical endpoint monitoring and detection project, not a complete EDR or antivirus product. It does not currently collect every Windows Event Log channel, DNS query, packet payload, USB event, registry change, or filesystem event. It does not query online threat-intelligence services. Baseline learning can learn malicious behavior if enabled on an already-compromised machine. It does not automatically kill processes, quarantine files, or block network traffic.

The five-voter design is an explainable heuristic. A majority vote is not proof. Validate findings with trusted telemetry and analyst review. The local trust voter uses manually configured process names, SHA-256 hashes and IP addresses; a trusted process name is a broad exception and should be used carefully.

## Data locations

- `data/security_events.db`: events, alerts, baseline and audit records.
- `data/config.json`: settings and local trust lists.
- `data/application.log`: application log.
- `detection_rules/`: JSON detection rule files.
- `reports/`: CSV exports.

Only monitor systems for which you have authorization.
