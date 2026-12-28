# Sentry-Watcher

### Windows Event Log Threat Detection & Monitoring

Sentry-Watcher is a lightweight Python-based Windows security monitoring tool designed to analyse Windows Event Logs, identify suspicious activities, detect potential security threats, and generate structured HTML investigation reports.

It uses built-in Windows event logging utilities and Python's standard library to provide security visibility without requiring third-party Python packages or external API integrations.

---

## Overview

Sentry-Watcher focuses on identifying suspicious system and account activities through event analysis and rule-based threat detection.

The tool collects relevant Windows security events, analyses event patterns, identifies potentially malicious behaviour, maps detected activities to MITRE ATT&CK techniques, and generates an HTML report containing security findings.

It also supports offline `.evtx` analysis and a demonstration mode for testing detection capabilities.

## Features

- **Windows Event Log Analysis:** Collects and analyses relevant Security, System, PowerShell and Sysmon events.
- **Threat Detection:** Identifies suspicious authentication patterns, account modifications, event log clearing and potentially malicious command execution.
- **Brute-Force Detection:** Detects repeated failed login attempts and password-spraying patterns.
- **PowerShell Monitoring:** Identifies suspicious encoded PowerShell commands and potentially malicious command-line activity.
- **MITRE ATT&CK Mapping:** Associates detected activities with relevant MITRE ATT&CK technique identifiers.
- **Severity Classification:** Categorises findings into Critical, High, Medium and Low severity levels.
- **EVTX File Analysis:** Supports investigation of previously exported Windows Event Log files.
- **Live Monitoring:** Provides continuous monitoring through configurable watch intervals.
- **HTML Reporting:** Generates structured reports containing detected alerts, event timestamps, affected hosts and MITRE mappings.
- **Demo Mode:** Provides simulated security events for testing without requiring a Windows environment.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and detection logic |
| Windows Event Logs | Security event collection |
| Windows `wevtutil` | Native event log querying |
| XML | Event log parsing |
| HTML & CSS | Security report generation |
| MITRE ATT&CK | Threat technique mapping |

**Dependencies:** Python standard library only. No external Python packages are required.

---

## Getting Started

### 1. Prerequisites

Before running Sentry-Watcher, ensure you have:

- Python 3.8 or later.
- Windows 10 or Windows 11 for live Windows event monitoring.
- Administrator privileges recommended for accessing protected event logs.
- Sysmon installed and configured if you want to analyse Sysmon event data.

**Note:** Demo mode can run on other operating systems because it uses simulated events rather than Windows event log collection.

### 2. Clone the Repository

Open Command Prompt, PowerShell or your preferred terminal.

```bash
git clone https://github.com/shahdevam8/Sentry-Watcher.git
```

Navigate into the project directory:

```bash
cd Sentry-Watcher
```

### 3. Verify Python Installation

Check whether Python is installed:

```bash
python --version
```

If Python is not recognised, install it from:

https://www.python.org/downloads/

No `requirements.txt` installation is necessary because the project uses Python's built-in standard library.

---

## Usage Guide

### 4. Run the Demonstration Mode

Start with demo mode to understand how Sentry-Watcher identifies and reports simulated security events.

```bash
python sentry.py --demo
```

This generates simulated security events and processes them through the detection engine.

You can observe:
- Detected suspicious activities.
- Alert severity classifications.
- MITRE ATT&CK technique mappings.
- Generated HTML security reports.

The demonstration does not perform real attacks or modify system security settings.

### 5. Analyse Windows Event Logs

On a Windows machine, open PowerShell or Command Prompt with appropriate privileges.

Run:

```bash
python sentry.py
```

By default, the application analyses the previous 24 hours of selected Windows event logs.

The collected events are processed through the detection engine, and findings are displayed in the terminal.

### 6. Configure the Monitoring Period

You can customise the event collection lookback period using `--hours`.

For example, to analyse the previous 48 hours:

```bash
python sentry.py --hours 48
```

### 7. Enable Continuous Monitoring

To continuously monitor Windows security events, use the `--watch` argument.

```bash
python sentry.py --watch 60
```

This configures the tool to refresh its monitoring cycle every 60 seconds.

You can also specify a monitoring period:

```bash
python sentry.py --hours 24 --watch 60
```

Press `Ctrl + C` to stop monitoring.

### 8. Analyse Exported EVTX Files

Sentry-Watcher supports offline analysis of exported Windows Event Log files.

Use:

```bash
python sentry.py --evtx "path\to\security.evtx"
```

This allows investigators to analyse previously collected Windows event logs without requiring access to the original system's live event channels.

### 9. Search Collected Events

You can investigate collected event data using the `--search` argument.

Example:

```bash
python sentry.py --search "username"
```

Search using an IP address or another relevant text value:

```bash
python sentry.py --search "192.168.1.10"
```

The tool displays matching event information in the terminal.

### 10. Configure Detection Thresholds

Sentry-Watcher provides a configurable threshold for identifying repeated authentication failures and password-spraying patterns.

The default threshold is 5.

For example:

```bash
python sentry.py --threshold 10
```

This changes the threshold to 10 matching attempts within the configured detection window.

### 11. Exclude Trusted IP Addresses

You can exclude known trusted IP addresses from the authentication-related detection rules.

Example:

```bash
python sentry.py --allow 192.168.1.10
```

Multiple trusted addresses can also be supplied:

```bash
python sentry.py --allow 192.168.1.10 --allow 192.168.1.20
```

---

## Security Reports

Sentry-Watcher automatically generates an HTML report after processing collected events.

The default output filename is:

```text
report.html
```

You can customise the report filename using `--report`.

Example:

```bash
python sentry.py --demo --report security-report.html
```

The generated report includes:

- Total events analysed.
- Detected security alerts.
- Severity classifications.
- Event timestamps in UTC.
- Affected host information.
- Alert descriptions.
- Associated MITRE ATT&CK technique identifiers.
- Event collection warnings and coverage gaps.

Open the generated HTML file in your browser to review the investigation results.

---

## Detection Coverage

Sentry-Watcher currently includes rule-based detection for activities such as:

| Detection Category | MITRE ATT&CK Mapping |
|---|---|
| Brute-force activity | T1110 |
| Password spraying | T1110.003 |
| Successful login after repeated failures | T1078 |
| Account creation | T1136 |
| Administrative group modifications | T1098.007 |
| Account lockouts | T1110 |
| Event log clearing | T1070.001 |
| Suspicious service installation | T1543.003 |
| Scheduled task creation | T1053.005 |
| Encoded PowerShell | T1059.001 |
| Download and execution indicators | T1105 |
| Credential dumping indicators | T1003.001 |
| Shadow copy deletion | T1490 |
| Windows Defender tampering | T1562.001 |

Detection results depend on available event data, logging configuration and the rules implemented in the application.

---

## Project Structure

```text
Sentry-Watcher/
│
├── sentry.py
│   └── Main application, event collection,
│       parsing, detection and reporting logic.
│
└── README.md
    └── Project documentation and usage guide.
```

---

## Troubleshooting

**1. Access Denied / Event Log Not Readable**

Some Windows event channels require elevated privileges.

- Run PowerShell as Administrator.
- Verify that the relevant event logging channels are available.
- Ensure your account has permission to read the selected logs.

**2. Sysmon Events Are Missing**

Sentry-Watcher can query Sysmon events when the corresponding operational channel is available.

Ensure Sysmon is installed, configured and generating events.

**3. No Alerts Generated**

Not every collected event indicates suspicious activity.

Check the selected time range, event availability and configured detection thresholds.

**4. HTML Report Not Found**

Check the terminal output for the report location and ensure the application has permission to write to the selected directory.

---

## Limitations

- Detection relies on predefined rules and event patterns.
- Detection coverage depends on Windows audit policies and available event logs.
- Sysmon-based detection requires Sysmon to be installed and configured.
- The tool does not automatically prevent, block or remediate threats.
- Detection results require human investigation and validation.
- It is a lightweight monitoring and analysis utility, not a replacement for a full enterprise EDR or SIEM solution.

---

## Future Development

Potential areas for further development include:

- Expanded Windows event detection coverage.
- Improved alert correlation and investigation workflows.
- Additional detection rules and MITRE ATT&CK mappings.
- Enhanced reporting and event visualisation.
- Configurable detection policies.
- Expanded endpoint monitoring capabilities.

---

## Responsible Use

Sentry-Watcher is intended for educational purposes, defensive security monitoring, authorised system administration and security investigation.

Only analyse systems and event logs that you own or have explicit permission to access.

---

## Author

**Devam Shah**

GitHub: https://github.com/shahdevam8/

## License

Refer to the repository for licensing information.
