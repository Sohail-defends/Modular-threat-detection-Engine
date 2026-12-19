Modular Threat Detection Engine

Engineered by Sohail Khan | SOC Analyst

A Windows-focused defensive endpoint monitoring and threat detection application built with Python and CustomTkinter.

The project is available in two versions:

- Windows EXE: Run the application without installing Python.
- Python Source Code: Install dependencies and run or modify the application yourself.

🖥️ Windows Executable (Recommended)

You can download the ready-to-use Windows version from GitHub Releases.

"Download Modular Threat Detection Engine v1.0.0" (https://github.com/Sohail-defends/Modular-threat-detection-Engine/releases/latest)

How to run the EXE

1. Download "ModularThreatDetectionEngine-v1.0-Windows.zip".
2. Extract the ZIP file.
3. Open the extracted folder.
4. Double-click "ModularThreatDetectionEngine.exe".

Python installation is not required.

Important: Keep the "_internal" folder and all supporting files together with the EXE. Do not move the EXE out of its folder.

Features

Five-Voter Detection Engine

The application uses five detection technologies:

1. Rule-Based Detection – Identifies activity matching configured detection rules.
2. Behavioral Analysis – Examines suspicious process behavior and command-line patterns.
3. Event Correlation – Correlates process and network activity.
4. Baseline Learning – Learns normal activity patterns.
5. Trust & Reputation – Checks locally configured trusted and blocked items.

The engine produces three possible classifications:

- 🔴 MALICIOUS
- 🟢 LEGITIMATE
- 🟡 UNDETERMINED

Each verdict includes supporting evidence and detection reasoning.

Other Capabilities

- Windows process monitoring.
- Outbound network connection monitoring.
- SQLite event and alert storage.
- Alert investigation workspace.
- Detection rule management.
- Local trusted and blocked lists.
- Baseline learning.
- CSV event and alert exports.
- Monitoring data reset.
- Configurable monitoring interval.

Python Installation

If you want to run or modify the source code:

Requirements:

- Windows 10 or newer.
- Python 3.10 or newer.

Install dependencies:

python -m pip install -r requirements.txt

Run the application:

python main.py

Project Structure

Modular-Threat-Detection-Engine/
│
├── main.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── detection_rules/
│   └── example_powershell_rule.json
│
├── data/
├── reports/
└── dist/

Current Monitoring Scope

The current version monitors:

- New process starts, including process name, PID, parent PID, username, executable path and command line when accessible.
- Newly observed outbound network connections, including owning PID, remote IP and port when accessible.
- Local SQLite event and alert history.

Important Limitations

This is an independent defensive endpoint monitoring project, not a replacement for professional EDR or antivirus software.

It does not currently collect every Windows Event Log channel, DNS query, packet payload, USB event, registry change or filesystem event.

It does not automatically terminate processes, quarantine files or block network traffic.

Detection results are heuristic and require analyst validation. A majority vote is not proof of compromise.

Technology Stack

- Python
- CustomTkinter
- psutil
- SQLite
- PyInstaller

Author

Sohail Khan

Cybersecurity | SOC Analysis | Blue Team | Threat Detection

GitHub: "Sohail-defends" (https://github.com/Sohail-defends)

Disclaimer

This project is developed for defensive cybersecurity learning, endpoint monitoring and authorized security testing.

Only monitor systems for which you have permission.
