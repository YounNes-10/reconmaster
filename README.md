# 🔍 ReconMaster — Cybersecurity Learning Toolkit

> **A complete cybersecurity learning path with hands-on Python tools — by YNS**

![Python](https://img.shields.io/badge/Python-3.6%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux&logoColor=white)
![Lessons](https://img.shields.io/badge/Lessons-3-orange)

---

## 📚 What Is This?

A structured **cybersecurity learning path** covering the essential phases of penetration testing. Each lesson includes:
- 📄 **Detailed notes** (in Darija 🇲🇦) with every command explained
- 🔧 **Custom Python tool** that automates what you learned

---

## 📂 Project Structure

```
reconmaster/
│
├── 📄 lesson_01_notes.md       # Reconnaissance — جمع المعلومات
├── 🔧 recon_tool/              # WHOIS, DNS, Subdomains, Headers
│
├── 📄 lesson_02_notes.md       # Scanning & Enumeration — فحص الشبكة
├── 🔧 network_scanner.py       # Port Scanner + Banner Grabbing
│
├── 📄 lesson_03_notes.md       # Vulnerability Analysis — تحليل الثغرات
├── 🔧 vuln_scanner.py          # Vuln Scanner + NVD + SSL Check
│
├── README.md
├── LICENSE
├── requirements.txt
└── setup.py
```

---

## ⚡ Lessons & Tools

### 📗 Lesson 1: Reconnaissance (Passive Recon)

**Notes:** [`lesson_01_notes.md`](lesson_01_notes.md)
**Tool:** [`recon_tool/`](recon_tool/)

| Module | Description |
|--------|-------------|
| 🔎 WHOIS Lookup | Domain registration info via TCP port 43 |
| 🌐 DNS Enumeration | A, AAAA, PTR records |
| 🗺️ Subdomain Discovery | Certificate Transparency via crt.sh |
| 🛡️ HTTP Headers | Server info + Security headers audit |
| 📊 Report Generation | Automatic text report |

```bash
python recon_tool.py example.com
```

---

### 📘 Lesson 2: Scanning & Enumeration

**Notes:** [`lesson_02_notes.md`](lesson_02_notes.md)
**Tool:** [`network_scanner.py`](network_scanner.py)

| Module | Description |
|--------|-------------|
| 🔌 TCP Port Scanning | Multi-threaded connect scan |
| 📡 Banner Grabbing | Service & version detection |
| 💻 OS Detection | TTL-based OS fingerprinting |
| ⚡ Multi-threaded | 100+ threads for fast scanning |
| 📊 Reports | JSON + TXT output |

```bash
# Interactive mode
python network_scanner.py

# With arguments
python network_scanner.py 192.168.1.1 --ports 1-1000 --threads 200
```

**Topics covered in notes:**
- All Nmap scan types (SYN, TCP, UDP)
- Service & version detection (`-sV`)
- OS detection (`-O`)
- NSE Scripts (vuln, http-enum, smb-vuln, etc.)
- Firewall evasion techniques
- Timing templates (`-T0` to `-T5`)
- Output formats & professional compound commands

---

### 📕 Lesson 3: Vulnerability Analysis

**Notes:** [`lesson_03_notes.md`](lesson_03_notes.md)
**Tool:** [`vuln_scanner.py`](vuln_scanner.py)

| Module | Description |
|--------|-------------|
| 🔍 Port Scan + Banners | Scan & grab service versions |
| 🛡️ Known Vulns DB | Check banners against known CVEs |
| 🌐 NVD API Search | Query NIST NVD for vulnerabilities |
| 🔒 HTTP Security | Audit security headers |
| 🔐 SSL/TLS Check | Protocol version & cipher analysis |
| 📊 Risk Assessment | CVSS-based severity scoring |

```bash
# Interactive mode
python vuln_scanner.py

# With arguments
python vuln_scanner.py target.com --ports 1-1000
```

**Topics covered in notes:**
- CVE system & how to search for vulnerabilities
- CVSS scoring (0-10 severity scale)
- Exploit Database & SearchSploit
- Nikto web scanner
- WPScan (WordPress security)
- SSL/TLS vulnerabilities (Heartbleed, POODLE, etc.)
- Complete vulnerability assessment methodology

---

## 🚀 Quick Start

```bash
# Clone the repo
git clone https://github.com/YounNes-10/reconmaster.git
cd reconmaster

# Run any tool
python recon_tool/recon_tool.py example.com
python network_scanner.py 192.168.1.1
python vuln_scanner.py target.com
```

> **Requirements:** Python 3.6+ (all tools use stdlib only — no pip install needed!)

---

## ⚠️ Legal Disclaimer

> **These tools are for authorized security testing and educational purposes ONLY.**
>
> Always obtain proper written authorization before testing any target.
> Unauthorized use is **illegal**. The author is not responsible for any misuse.

---

## 🗺️ Roadmap

- [x] Lesson 1: Reconnaissance
- [x] Lesson 2: Scanning & Enumeration
- [x] Lesson 3: Vulnerability Analysis
- [ ] Lesson 4: Exploitation (Metasploit, Shells)
- [ ] Lesson 5: Post-Exploitation
- [ ] Lesson 6: Reporting

---

## 👤 Author

**YNS** — Cybersecurity Student 🇲🇦
Built as a hands-on learning path for penetration testing.

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
