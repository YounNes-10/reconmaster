# 🔍 ReconMaster v1.0

> **A comprehensive reconnaissance & information gathering tool for penetration testers.**

![Python](https://img.shields.io/badge/Python-3.6%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux&logoColor=white)

---

## ⚡ Features

| Module | Description | Type |
|--------|-------------|------|
| 🔎 **WHOIS Lookup** | Domain registration info (registrar, dates, name servers) | Passive |
| 🌐 **DNS Enumeration** | A, AAAA, PTR records + dig command suggestions | Passive |
| 🗺️ **Subdomain Discovery** | Certificate Transparency via crt.sh | Passive |
| 🛡️ **HTTP Headers Analysis** | Server info, technologies, security headers audit | Semi-Passive |
| 📊 **Report Generation** | Automatic text report saved to file | — |

---

## 🚀 Installation

### Quick Install (Kali Linux)

```bash
git clone https://github.com/YOUR_USERNAME/reconmaster.git
cd reconmaster
pip3 install .
```

### Manual Install

```bash
git clone https://github.com/YOUR_USERNAME/reconmaster.git
cd reconmaster
chmod +x recon_tool.py
sudo cp recon_tool.py /usr/local/bin/reconmaster
```

---

## 📖 Usage

```bash
# Using the installed command
reconmaster example.com

# Or run directly
python3 recon_tool.py example.com

# Interactive mode (will prompt for domain)
python3 recon_tool.py
```

### Example Output

```
╔══════════════════════════════════════════╗
║         🔍 ReconMaster v1.0             ║
║    أداة جمع المعلومات الشاملة           ║
║    Lesson 1: Reconnaissance             ║
╚══════════════════════════════════════════╝

🎯 الهدف: example.com

==================================================
  📌 WHOIS Lookup
==================================================

  [+] Domain Name: EXAMPLE.COM
  [+] Registrar: ICANN
  [+] Creation Date: 1995-08-14
  ...
```

---

## 📂 Project Structure

```
reconmaster/
├── recon_tool.py       # Main tool (all modules)
├── setup.py            # Installation script
├── requirements.txt    # Dependencies (stdlib only)
├── README.md           # This file
└── LICENSE             # MIT License
```

---

## 🛡️ Modules Explained

### 1. WHOIS Lookup
Connects to WHOIS servers (port 43) to retrieve domain registration data:
- Registrar information
- Creation / Expiration dates
- Name servers
- DNSSEC status

### 2. DNS Enumeration
Uses Python's `socket` module to resolve:
- **A Record** — IPv4 address
- **AAAA Record** — IPv6 address
- **PTR Record** — Reverse DNS

Also suggests `dig` commands for MX, NS, TXT, SOA, and Zone Transfer.

### 3. Subdomain Discovery
Queries **crt.sh** (Certificate Transparency logs) to discover subdomains passively.
- No direct contact with the target
- Resolves found subdomains to IPs
- Filters out wildcards

### 4. HTTP Headers Analysis
Sends HTTP/HTTPS requests and analyzes response headers:
- **Server** — Web server identification
- **X-Powered-By** — Technology detection
- **Security Headers Audit** — Checks for X-Frame-Options, HSTS, CSP, etc.

---

## ⚠️ Legal Disclaimer

> **This tool is intended for authorized security testing and educational purposes ONLY.**
>
> Always obtain proper written authorization before performing reconnaissance on any target.
> Unauthorized use of this tool against systems you do not own or have permission to test is **illegal**.
>
> The author is not responsible for any misuse or damage caused by this tool.

---

## 🗺️ Roadmap

- [ ] Add Nmap integration (Active Recon)
- [ ] Add Google Dorking module
- [ ] Add Shodan API integration
- [ ] HTML report generation
- [ ] Multi-threaded subdomain resolution
- [ ] Add port scanning module

---

## 👤 Author

**YNS** — Pentesting Student  
Built as part of the **Lesson 1: Reconnaissance** curriculum.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
