# NetShield Auditor | درع الشبكة

A 100% local, defensive **Network Configuration & Security Log Auditor** web application with a bilingual **Arabic (RTL) / English (LTR)** interface.

> **Defensive Design**: This application analyzes configuration exports and log files that you paste or upload locally. It performs **no** active network scanning, socket probing, or external requests.

## Features

- **Firewall Rules Auditor**: Analyzes `ufw`, `iptables`, and Cisco ACL snippets for default-allow policies, overly permissive `ANY -> ANY` rules, and exposed sensitive ports (`23/Telnet`, `445/SMB`, `3389/RDP`, `6379/Redis`, etc.).
- **Open-Port / Socket Auditor**: Parses `ss -tulnp`, `netstat`, `nmap` text exports, or CSV port lists to detect services bound to wildcard interfaces (`0.0.0.0` / `::`) vs localhost (`127.0.0.1`).
- **Device & SSH Configuration Auditor**: Audits `/etc/ssh/sshd_config`, Cisco IOS router configs, and JSON software/device inventories for weak authentication, cleartext management protocols, and outdated baseline components.
- **Security & Auth Log Analyzer**: Aggregates failed SSH/auth attempts, targeted privileged accounts, `UFW BLOCK` drops, and HTTP `401`/`403` spikes, highlighting top source IPs and defensive mitigation commands.
- **Bilingual RTL/LTR UI & Exports**: Toggle instantaneously between Arabic (`RTL`) and English (`LTR`), filter findings by severity or keyword, inspect past runs in History, and export **JSON** or **Markdown** reports.

## Quick Start

```powershell
python server.py
```

Open `http://127.0.0.1:8765` in your browser.

## Install as Desktop & Mobile App (PWA)

NetShield Auditor includes a Web App Manifest, Service Worker, PNG/SVG icons, and an **offline JavaScript audit engine** (`static/audit-engine.js`) so you can install it as a standalone app and run audits offline:

- **Desktop (Windows / macOS / Linux)**: Open `http://127.0.0.1:8765` in Chrome or Edge, then click **Install App / تثبيت التطبيق** (or the install icon in the address bar).
- **Phone (Android / iPhone)**: Run `python server.py --lan` on your PC, open `http://<YOUR_PC_IP>:8765` on your phone (over the same Wi-Fi), and tap **Install App** / **Add to Home Screen**. Once installed, it works offline on your phone even without the PC server running.

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
