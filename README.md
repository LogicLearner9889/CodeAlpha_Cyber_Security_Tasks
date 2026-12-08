<div align="center">

#  CodeAlpha Cyber Security Internship

**Hands-On Network Defense, Secure Coding, Phishing Awareness & Intrusion Detection Portfolio**

[![Internship](https://img.shields.io/badge/Internship-CodeAlpha-1f6feb?style=flat-square&logo=github)](https://www.codealpha.tech)
[![Domain](https://img.shields.io/badge/Domain-Cyber_Security-0d1117?style=flat-square&logo=kalilinux&logoColor=white)](https://github.com/YOUR_USERNAME/CodeAlpha_ProjectName)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Status-Completed-2ea043?style=flat-square)](https://github.com/YOUR_USERNAME/CodeAlpha_ProjectName)

---

[Overview](#-overview) •
[Architecture](#-defense-in-depth-architecture) •
[Task Summary](#-project-summary) •
[Setup & Usage](#%EF%B8%8F-setup--usage-guide) •
[Contact](#-connect--verify)

</div>

---

##  Overview

Welcome to my **CodeAlpha Cyber Security Internship** repository. Modern cybersecurity requires a **defense-in-depth** approach—securing raw network traffic, hardening application source code against vulnerabilities, monitoring perimeters for real-time intrusions, and training users to detect social engineering attacks.

This single repository brings together all four practical cybersecurity tasks completed during the program, organized cleanly with clear technical explanations and step-by-step execution instructions.

* **Repository Standard:** `CodeAlpha_ProjectName`
* **Focus Areas:** `Packet Sniffing` • `Social Engineering Defense` • `Secure Code Auditing` • `Network Intrusion Detection`

---

##  Defense-in-Depth Architecture

```mermaid
flowchart LR
    A(("Live Traffic &<br/>User Activity")) --> B["Task 01: Network Sniffer<br/>(Python & Scapy)"]
    A --> C["Task 02: Phishing Defense<br/>(Interactive Training)"]
    A --> D["Task 03: Secure Code Audit<br/>(SAST & Remediation)"]
    A --> E["Task 04: NIDS Engine<br/>(Suricata / Snort)"]

    B --> F[" Complete Security Visibility"]
    C --> F
    D --> F
    E --> F
```

---

##  Project Summary

| # | Task Title | Security Layer | Tools & Technologies | Status |
| :--- | :--- | :--- | :--- | :---: |
| **01** | [**Basic Network Sniffer**](#-task-01-basic-network-sniffer) | Network / Transport | `Python`, `Scapy`, `Socket` |  Completed |
| **02** | [**Phishing Awareness Training**](#-task-02-phishing-awareness-training) | Human / Social | `HTML5`, `CSS3`, `JavaScript` |  Completed |
| **03** | [**Secure Coding Review**](#-task-03-secure-coding-review) | Application Code | `Bandit`, `OWASP Top 10`, `Python` | Completed |
| **04** | [**Network Intrusion Detection (NIDS)**](#-task-04-network-intrusion-detection-system-nids) | Perimeter Defense | `Suricata`, `Snort`, `Custom Rules` |  Completed |

---

##  Repository Structure

```text
CodeAlpha_ProjectName/
├── Task1_Basic_Network_Sniffer/
│   ├── sniffer.py                  # Live packet capture & protocol dissection script
│   └── requirements.txt            # Python dependencies (scapy)
├── Task2_Phishing_Awareness_Training/
│   ├── index.html                  # Interactive phishing awareness module & quiz
│   └── Phishing_Defense_Deck.pdf   # Educational slide presentation
├── Task3_Secure_Coding_Review/
│   ├── vulnerable_app.py           # Sample application with intentional security flaws
│   ├── remediated_app.py           # Hardened version with security patches applied
│   └── Security_Audit_Report.md    # Vulnerability findings & remediation steps
├── Task4_Network_Intrusion_Detection/
│   ├── custom.rules                # Custom Suricata / Snort detection signatures
│   └── suricata.yaml               # IDS engine configuration file
└── README.md                       # Complete repository documentation
```

---

##  Setup & Usage Guide

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/CodeAlpha_ProjectName.git
cd CodeAlpha_ProjectName
```

---

###  Task 01: Basic Network Sniffer

**Overview:**  
A Python-based packet analyzer built to capture live network traffic and inspect packet headers across the OSI layers. It extracts **Source IP**, **Destination IP**, **Protocols** (`TCP`, `UDP`, `ICMP`), ports, and raw payloads to help understand how data moves across a network.

**How to Run:**
```bash
cd Task1_Basic_Network_Sniffer
pip install -r requirements.txt
sudo python3 sniffer.py
```

---

###  Task 02: Phishing Awareness Training

**Overview:**  
An interactive web-based training module designed to help users recognize phishing emails, spoofed domains, fake login pages, and social engineering tactics. Includes real-world examples, best practices, and an interactive quiz.

**How to Run:**
```bash
cd Task2_Phishing_Awareness_Training
# Open index.html in any web browser
xdg-open index.html    # Linux
# open index.html      # macOS
# start index.html     # Windows
```

---

###  Task 03: Secure Coding Review

**Overview:**  
A security audit of a sample Python application using both automated static analysis (`Bandit`) and manual code inspection. Identifies critical vulnerabilities based on the **OWASP Top 10** (such as SQL Injection, Hardcoded Secrets, and Cross-Site Scripting) and provides patched, secure code.

**How to Run:**
```bash
cd Task3_Secure_Coding_Review
pip install bandit
bandit -r vulnerable_app.py
```

---

###  Task 04: Network Intrusion Detection System (NIDS)

**Overview:**  
A network-based intrusion detection setup using **Suricata / Snort** configured with custom rules to monitor live network traffic, detect suspicious activity (such as port scans and ICMP floods), and generate real-time security alerts.

**How to Run:**
```bash
cd Task4_Network_Intrusion_Detection
sudo suricata -T -c suricata.yaml -S custom.rules
sudo suricata -c suricata.yaml -S custom.rules -i eth0
tail -f /var/log/suricata/fast.log
```

---

##  Disclaimer

> All scripts, vulnerable code samples, and IDS configurations in this repository are developed strictly for **educational purposes and authorized testing** as part of the **CodeAlpha Cyber Security Internship**.

---

</div>
