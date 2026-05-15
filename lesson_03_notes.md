# 🛡️ ملخص الدرس 3: Vulnerability Analysis — تحليل الثغرات
> **التاريخ:** 16/05/2026
> **المؤلف:** YNS

---

## 📌 شنو هو الـ Vulnerability Analysis؟

بعد ما:
1. ✅ جمعنا المعلومات (Recon — الدرس 1)
2. ✅ فحصنا البورتات والخدمات (Scanning — الدرس 2)

دابا **كنقلبو على الثغرات** فالخدمات اللي لقينا! 🔥

> ⚡ الهدف: نعرفو **شنو هي نقاط الضعف** باش نقدو نستغلوها (Exploitation — الدرس 4)

---

## 🔑 المفاهيم الأساسية

### 1. شنو هي الثغرة (Vulnerability)؟

**ثغرة** = **نقطة ضعف** فالنظام أو البرنامج ممكن يستغلها مهاجم.

أنواع الثغرات:
```
النوع                          مثال
──────────────────────        ─────────────────────────────────
Software Vulnerability         ثغرة فإصدار قديم ديال Apache
Misconfiguration               FTP كيقبل Anonymous Login
Default Credentials            admin/admin أو root/toor
Missing Patches                نظام ما محدثش
Weak Encryption                 استعمال SSL قديم (SSLv3)
Injection Flaws                SQL Injection, Command Injection
Authentication Bypass          تجاوز صفحة Login
Information Disclosure         معلومات حساسة مكشوفة
```

---

### 2. CVE — Common Vulnerabilities and Exposures

**CVE** = **رقم تعريف فريد** لكل ثغرة مكتشفة فالعالم.

```
الصيغة: CVE-[السنة]-[الرقم]
مثال:   CVE-2021-44228 (Log4Shell)
        CVE-2017-0144 (EternalBlue)
        CVE-2014-0160 (Heartbleed)
```

**فين نقلبو:**
- 🔗 [cve.mitre.org](https://cve.mitre.org) — القاعدة الرسمية
- 🔗 [nvd.nist.gov](https://nvd.nist.gov) — قاعدة بيانات NIST
- 🔗 [cvedetails.com](https://cvedetails.com) — بحث سهل

---

### 3. CVSS — نظام تقييم خطورة الثغرات

**CVSS** = درجة من **0 إلى 10** كتقيس خطورة الثغرة.

```
الدرجة     المستوى        اللون       شنو كنديرو
────────   ──────────    ─────────   ─────────────────────
0.0        None          ⚪          لا شيء
0.1 - 3.9  Low           🟢          إصلاح عادي
4.0 - 6.9  Medium        🟡          إصلاح فالقريب
7.0 - 8.9  High          🟠          إصلاح فوري!
9.0 - 10   Critical      🔴          طوارئ! إصلاح دابا! 🔥
```

#### عناصر CVSS:
```
Attack Vector (AV)     → منين كيجي الهجوم (Network, Adjacent, Local, Physical)
Attack Complexity (AC)  → صعوبة الهجوم (Low, High)
Privileges Required    → واش خاصك privileges (None, Low, High)
User Interaction       → واش خاص المستخدم يدير شي حاجة (None, Required)
Impact                 → Confidentiality + Integrity + Availability
```

---

### 4. Exploit Database — قاعدة بيانات الاستغلال

**Exploit DB** = مكتبة ديال **exploits جاهزة** لثغرات معروفة.

```
🔗 exploit-db.com          → الموقع الرسمي
🔗 searchsploit (CLI)      → أداة سطر الأوامر (مدمجة فـ Kali)
🔗 github.com/exploits      → exploits على GitHub
🔗 packetstormsecurity.com → مصدر إضافي
```

---
---

# 📋 كل الأدوات والأوامر مشروحين

---

## 1️⃣ Nmap NSE — سكريبتات كشف الثغرات

```bash
nmap --script=vuln target.com
```
> 🔸 **علاش:** كيشغل **كل** سكريبتات كشف الثغرات ديال Nmap
> 🔸 كيقلب على: CVEs معروفة، ثغرات الويب، SMB، SSL...

```bash
nmap --script=vuln -sV -p 80,443,445,3306 target.com
```
> 🔸 **علاش:** فحص مركز — كنحدد البورتات + كشف الإصدارات + كشف الثغرات

```bash
nmap --script=smb-vuln-ms17-010 -p 445 target.com
```
> 🔸 **علاش:** كيقلب تحديدا على **EternalBlue** — الثغرة اللي ضربات العالم فـ 2017

```bash
nmap --script=http-shellshock --script-args uri=/cgi-bin/test.cgi -p 80 target.com
```
> 🔸 **علاش:** كيقلب على ثغرة **Shellshock** فـ CGI scripts

```bash
nmap --script=ssl-heartbleed -p 443 target.com
```
> 🔸 **علاش:** كيقلب على ثغرة **Heartbleed** فـ OpenSSL

```bash
nmap --script=http-vuln-cve2017-5638 -p 80 target.com
```
> 🔸 **علاش:** كيقلب على ثغرة **Apache Struts** (RCE)

---

## 2️⃣ Nikto — فحص سيرفرات الويب

### شنو هو Nikto؟
أداة كتفحص سيرفرات الويب وكتقلب على:
- إصدارات قديمة فيها ثغرات
- ملفات وصفحات حساسة مكشوفة
- إعدادات أمنية ضعيفة
- أكثر من **6,700 فحص**

```bash
nikto -h http://target.com
```
> 🔸 **علاش:** فحص أساسي — كيقلب على **كل شيء**

```bash
nikto -h http://target.com -p 8080
```
> 🔸 **علاش:** فحص على **بورت محدد**

```bash
nikto -h http://target.com -ssl
```
> 🔸 **علاش:** فحص مع **HTTPS/SSL**

```bash
nikto -h http://target.com -o report.html -Format html
```
> 🔸 **علاش:** حفظ التقرير فـ **ملف HTML** مزيان

```bash
nikto -h http://target.com -Tuning 9
```
> 🔸 **علاش:** فحص **SQL Injection** بالتحديد
> 🔸 أنواع الـ Tuning:
```
1 = Interesting Files
2 = Misconfiguration
3 = Information Disclosure
4 = Injection (XSS/Script)
5 = Remote File Retrieval
6 = Denial of Service
7 = Remote File Retrieval (server wide)
8 = Command Execution
9 = SQL Injection
0 = File Upload
```

---

## 3️⃣ SearchSploit — البحث فـ Exploit Database

### شنو هو SearchSploit؟
أداة سطر أوامر مدمجة فـ Kali كتقلب فـ **Exploit DB** بدون إنترنت (offline)

```bash
searchsploit apache 2.4
```
> 🔸 **علاش:** كيقلب على ثغرات **Apache 2.4**

```bash
searchsploit openssh 7
```
> 🔸 **علاش:** كيقلب على ثغرات **OpenSSH 7.x**

```bash
searchsploit wordpress 5.0
```
> 🔸 **علاش:** كيقلب على ثغرات **WordPress 5.0**

```bash
searchsploit -x 12345
```
> 🔸 **علاش:** كيعرض **تفاصيل** الـ exploit رقم 12345

```bash
searchsploit -m 12345
```
> 🔸 **علاش:** كينسخ الـ exploit لـ **المجلد الحالي** باش تستعملو

```bash
searchsploit --cve CVE-2021-44228
```
> 🔸 **علاش:** كيقلب بـ **رقم CVE** مباشرة

```bash
searchsploit -j apache 2.4
```
> 🔸 **علاش:** النتائج بـ **JSON** — مفيد للأدوات الأخرى

---

## 4️⃣ WPScan — فحص WordPress

### علاش WordPress؟
- **43%** ديال المواقع فالعالم خدامين بـ WordPress!
- ثغرات فـ Plugins و Themes بزاف

```bash
wpscan --url http://target.com
```
> 🔸 **علاش:** فحص أساسي — إصدار WordPress + Themes + Plugins

```bash
wpscan --url http://target.com --enumerate u
```
> 🔸 **علاش:** كيعدد **المستخدمين** (usernames) — مفيد لـ Brute Force

```bash
wpscan --url http://target.com --enumerate vp
```
> 🔸 **علاش:** كيقلب على **Plugins فيهم ثغرات** (Vulnerable Plugins)

```bash
wpscan --url http://target.com --enumerate vt
```
> 🔸 **علاش:** كيقلب على **Themes فيهم ثغرات**

```bash
wpscan --url http://target.com -U users.txt -P passwords.txt
```
> 🔸 **علاش:** **Brute Force** على صفحة Login ديال WordPress 🔥

```bash
wpscan --url http://target.com --api-token YOUR_TOKEN
```
> 🔸 **علاش:** كيستعمل **WPVulnDB API** باش يعطيك تفاصيل أكثر على الثغرات

---

## 5️⃣ SSL/TLS Testing — فحص التشفير

```bash
nmap --script=ssl-enum-ciphers -p 443 target.com
```
> 🔸 **علاش:** كيعرض **كل** الـ ciphers المدعومة + درجة الأمان ديال كل واحدة

```bash
sslscan target.com
```
> 🔸 **علاش:** فحص شامل لـ SSL/TLS:
> - الإصدارات المدعومة (SSLv3, TLS 1.0, 1.1, 1.2, 1.3)
> - الـ Ciphers الضعيفة
> - الشهادة وتفاصيلها

```bash
testssl.sh target.com
```
> 🔸 **علاش:** أقوى أداة لفحص SSL — كيقلب على:
> - Heartbleed, POODLE, BEAST, CRIME, ROBOT
> - Forward Secrecy
> - Certificate chain
> - HSTS

### الثغرات المعروفة فـ SSL/TLS:
```
الثغرة          الإصدار المتأثر     CVE                الخطورة
───────────    ────────────────    ──────────────     ────────
Heartbleed     OpenSSL 1.0.1       CVE-2014-0160      🔴 Critical
POODLE         SSLv3               CVE-2014-3566      🟠 High
BEAST          TLS 1.0             CVE-2011-3389      🟡 Medium
CRIME          TLS + Compression   CVE-2012-4929      🟠 High
ROBOT          RSA encryption      CVE-2017-13099     🟠 High
DROWN          SSLv2               CVE-2016-0800      🔴 Critical
```

---

## 6️⃣ Banner Analysis — تحليل البانرات

```bash
nc -nv target.com 80
```
> 🔸 **علاش:** Netcat — كيتصل بالبورت وكيقرا **البانر** يدويا

```bash
curl -sI http://target.com
```
> 🔸 **علاش:** كيعرض HTTP Headers — فيها معلومات على **الإصدارات**

### شنو كنقلبو عليه فالبانر:
```
Server: Apache/2.4.41 (Ubuntu)     → كنقلبو فـ CVE: "Apache 2.4.41"
X-Powered-By: PHP/7.4.3           → كنقلبو فـ CVE: "PHP 7.4.3"
OpenSSH_7.6p1                      → كنقلبو فـ CVE: "OpenSSH 7.6"
vsftpd 2.3.4                      → ثغرة Backdoor معروفة! 🔥
ProFTPD 1.3.5                     → ثغرات معروفة
```

---

## 7️⃣ منهجية كاملة — من الفحص للثغرة

```
الخطوة 1: Nmap Scan
    ↓
nmap -sV -sC -p- target.com -oA scan
    ↓
الخطوة 2: تحليل النتائج
    ↓
شنو البورتات المفتوحة؟ شنو الخدمات؟ شنو الإصدارات؟
    ↓
الخطوة 3: البحث على الثغرات
    ↓
searchsploit [service] [version]
cvedetails.com → بحث بالإصدار
    ↓
الخطوة 4: فحص آلي
    ↓
nmap --script=vuln target.com
nikto -h http://target.com (إلا كان ويب)
    ↓
الخطوة 5: التحقق اليدوي
    ↓
نتأكدو بلي الثغرة فعلا موجودة وقابلة للاستغلال
    ↓
الخطوة 6: التقرير
    ↓
كنوثقو كل ثغرة بـ: CVE + CVSS + الدليل + التوصية
```

---
---

# 🔨 الأداة لي بنيناها: vuln_scanner.py

أداة Python كاملة كدير هاد الوظائف كاملين **أوتوماتيك**:
1. ✅ فحص البورتات + كشف الخدمات والإصدارات (Banner Grabbing)
2. ✅ البحث فـ قاعدة بيانات CVE عبر NVD API (بلا مفتاح)
3. ✅ فحص Security Headers ديال الويب
4. ✅ فحص SSL/TLS
5. ✅ تقييم المخاطر (CVSS scoring)
6. ✅ تقرير كامل JSON + TXT

### باش تشغلها:
```bash
python vuln_scanner.py
```
> من بعد غادي يطلب منك تدخل الهدف

```bash
python vuln_scanner.py target.com --ports 1-1000
```
> تقدر تحدد الهدف والبورتات مباشرة

---

# 🎯 الخطوة الجاية

**الدرس 4: Exploitation — الاستغلال**
- Metasploit Framework
- استغلال الثغرات عمليا
- Payloads و Shells
- Post-Exploitation
