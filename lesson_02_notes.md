# 🔎 ملخص الدرس 2: Scanning & Enumeration — فحص الشبكة والخدمات
> **التاريخ:** 16/05/2026
> **المؤلف:** YNS

---

## 📌 شنو هو الـ Scanning & Enumeration؟

بعد ما جمعنا المعلومات فالدرس 1 (Recon)، دابا **كنتواصلو مباشرة مع الهدف** باش نعرفو:
- شنو هي **البورتات المفتوحة** (Open Ports)
- شنو هي **الخدمات** اللي خدامة (Services)
- شنو هو **نظام التشغيل** (OS)
- شنو هي **الإصدارات** ديال كل خدمة (Versions)

> ⚡ هاد المرحلة = **Active Recon** — خاصك **إذن (Authorization)** باش ديرها!

---

## 🔑 المفاهيم الأساسية

### شنو هو الـ Port؟
- Port = **باب** فالسيرفر
- كل خدمة كتخدم على port معين
- عندنا **65,535** port ممكن

### أنواع البورتات:
```
البورتات المعروفة (Well-Known):     0 - 1023
البورتات المسجلة (Registered):     1024 - 49151
البورتات الديناميكية (Dynamic):     49152 - 65535
```

### أهم البورتات اللي خاصك تعرفهم:
```
Port    الخدمة             علاش مهم
─────   ─────────────      ──────────────────────────────────
21      FTP                نقل الملفات — ممكن Anonymous Login!
22      SSH                التحكم عن بعد — Brute Force
23      Telnet             بحال SSH ولكن بلا تشفير ⚠️
25      SMTP               إرسال الإيميل — Email Spoofing
53      DNS                ممكن Zone Transfer
80      HTTP               موقع ويب — ثغرات الويب
110     POP3               استقبال الإيميل
111     RPCBind            خدمات RPC — ثغرات كلاسيكية
135     MSRPC              Windows RPC — ثغرات Windows
139     NetBIOS            مشاركة الملفات Windows
143     IMAP               إيميل — ممكن credentials
443     HTTPS              موقع ويب آمن
445     SMB                مشاركة ملفات Windows — EternalBlue! 🔥
993     IMAPS              إيميل مشفر
1433    MSSQL              قاعدة بيانات Microsoft
1521    Oracle DB          قاعدة بيانات Oracle
3306    MySQL              قاعدة بيانات MySQL
3389    RDP                Remote Desktop — Brute Force
5432    PostgreSQL         قاعدة بيانات PostgreSQL
5900    VNC                التحكم عن بعد — ضعيف غالبا
6379    Redis              قاعدة بيانات — غالبا بلا password!
8080    HTTP Proxy         بروكسي أو تطبيق ويب
8443    HTTPS Alt          HTTPS بديل
27017   MongoDB            قاعدة بيانات — غالبا مكشوفة!
```

---

## 📂 الـ TCP vs UDP

### TCP (Transmission Control Protocol):
```
الخطوات (Three-Way Handshake):
1. أنت → SYN → السيرفر        "واش كاين شي حد؟"
2. السيرفر → SYN-ACK → أنت    "أه، أنا هنا!"
3. أنت → ACK → السيرفر         "مزيان، يلاه نهضرو!"
```
- ✅ **موثوق** — كيتأكد بلي الداتا وصلات
- ⚠️ **أبطأ** — خاصو يدير handshake

### UDP (User Datagram Protocol):
```
أنت → Data → السيرفر    "ها الداتا، ما عندي ما نتسنى!"
```
- ✅ **سريع** — ما كيتسناش
- ⚠️ **ما موثوقش** — ما كيعرفش واش وصلات

---
---

# 📋 كل أوامر Nmap مشروحين

---

## 1️⃣ Host Discovery — واش الهدف حي؟

```bash
nmap -sn 192.168.1.0/24
```
> 🔸 **علاش:** كيقلب على **كل الأجهزة الحية** فالشبكة بدون ما يسكاني البورتات
> 🔸 `-sn` = Ping Scan (No port scan)

```bash
nmap -sn -PE 192.168.1.0/24
```
> 🔸 **علاش:** كيستعمل **ICMP Echo** (ping كلاسيكي) باش يلقى الأجهزة

```bash
nmap -sn -PS22,80,443 192.168.1.0/24
```
> 🔸 **علاش:** كيرسل **TCP SYN** على البورتات المحددة — مفيد إلا ICMP محجوب

```bash
nmap -Pn target.com
```
> 🔸 **علاش:** كيتجاهل الـ ping — كيسكاني **حتى إلا الهدف ما جاوبش على ping**
> 🔸 مفيد للأهداف اللي عندها **Firewall كيحجب ICMP**

---

## 2️⃣ Port Scanning — فحص البورتات

### أنواع الـ Scan:

```bash
nmap -sS target.com
```
> 🔸 **SYN Scan (Half-Open)** — الأكثر استعمالا ✅
> 🔸 كيرسل SYN، إلا جاه SYN-ACK = **البورت مفتوح**
> 🔸 ما كيكملش الـ handshake = **صعب يتكشف** (Stealth)

```bash
nmap -sT target.com
```
> 🔸 **TCP Connect Scan** — كيكمل الـ handshake كامل
> 🔸 أبطأ من SYN ولكن **ما خاصوش root**

```bash
nmap -sU target.com
```
> 🔸 **UDP Scan** — كيسكاني خدمات UDP (DNS, SNMP, DHCP...)
> 🔸 ⚠️ **بطيء بزاف** — UDP ما كيجاوبش دائما

```bash
nmap -sS -sU target.com
```
> 🔸 **علاش:** كيسكاني **TCP و UDP** مع بعض — فحص شامل

### تحديد البورتات:

```bash
nmap -p 80,443,8080 target.com
```
> 🔸 **علاش:** كيسكاني غير **البورتات المحددة**

```bash
nmap -p 1-1000 target.com
```
> 🔸 **علاش:** كيسكاني **مجال** ديال البورتات (من 1 حتى 1000)

```bash
nmap -p- target.com
```
> 🔸 **علاش:** كيسكاني **كل** 65,535 بورت — **الأشمل** ⚡
> 🔸 ⚠️ كياخد وقت!

```bash
nmap --top-ports 100 target.com
```
> 🔸 **علاش:** كيسكاني **أكثر 100 بورت استعمالا** — سريع ومفيد

---

## 3️⃣ Service & Version Detection — كشف الخدمات

```bash
nmap -sV target.com
```
> 🔸 **علاش:** كيعطيك **اسم الخدمة + الإصدار** ديالها
> 🔸 مثال: `Apache httpd 2.4.41` — تقدر تقلب على ثغرات هاد الإصدار!

```bash
nmap -sV --version-intensity 5 target.com
```
> 🔸 **علاش:** كيزيد **الدقة** فكشف الإصدارات (من 0 حتى 9)

```bash
nmap -sV --version-all target.com
```
> 🔸 **علاش:** كيجرب **كل** الـ probes باش يكشف الإصدار — **الأدق** ولكن أبطأ

---

## 4️⃣ OS Detection — كشف نظام التشغيل

```bash
nmap -O target.com
```
> 🔸 **علاش:** كيحاول يعرف **نظام التشغيل** (Windows, Linux, macOS...)
> 🔸 كيحلل الطريقة اللي TCP كيجاوب بيها (TCP/IP Fingerprinting)

```bash
nmap -O --osscan-guess target.com
```
> 🔸 **علاش:** كيعطيك **تخمين أكثر** حتى إلا ما كانش متأكد

```bash
nmap -A target.com
```
> 🔸 **علاش:** **الفحص الشامل!** 🔥 — كيدير:
> - OS Detection (`-O`)
> - Service Version (`-sV`)
> - Script Scanning (`-sC`)
> - Traceroute (`--traceroute`)

---

## 5️⃣ NSE Scripts — سكريبتات Nmap

### شنو هو NSE؟
**Nmap Scripting Engine** — محرك سكريبتات مدمج فـ Nmap.
عندو **600+** سكريبت جاهزين لـ: كشف الثغرات، brute force، معلومات إضافية...

```bash
nmap -sC target.com
```
> 🔸 **علاش:** كيشغل **السكريبتات الافتراضية** (safe scripts)

```bash
nmap --script=vuln target.com
```
> 🔸 **علاش:** كيقلب على **ثغرات معروفة** فالخدمات المكتشفة 🔥

```bash
nmap --script=http-enum target.com
```
> 🔸 **علاش:** كيقلب على **مجلدات وملفات مخفية** فسيرفر الويب

```bash
nmap --script=smb-vuln* -p 445 target.com
```
> 🔸 **علاش:** كيقلب على **ثغرات SMB** (مثل EternalBlue!)

```bash
nmap --script=ftp-anon -p 21 target.com
```
> 🔸 **علاش:** كيشوف واش **FTP كيقبل Anonymous Login**

```bash
nmap --script=ssl-heartbleed -p 443 target.com
```
> 🔸 **علاش:** كيقلب على ثغرة **Heartbleed** فـ SSL

```bash
nmap --script=dns-brute target.com
```
> 🔸 **علاش:** **Brute-force** ديال subdomains عبر DNS

---

## 6️⃣ Timing & Performance — السرعة

```bash
nmap -T0 target.com     # Paranoid   (أبطأ — ما كيتكشفش)
nmap -T1 target.com     # Sneaky     (بطيء)
nmap -T2 target.com     # Polite     (عادي)
nmap -T3 target.com     # Normal     (افتراضي)
nmap -T4 target.com     # Aggressive (سريع — مفيد للـ CTF) ✅
nmap -T5 target.com     # Insane     (أسرع — ممكن يفوت بورتات)
```

---

## 7️⃣ Output — حفظ النتائج

```bash
nmap -oN scan.txt target.com
```
> 🔸 **Normal Output** — نص عادي

```bash
nmap -oX scan.xml target.com
```
> 🔸 **XML Output** — باش تستعملو مع أدوات أخرى

```bash
nmap -oG scan.gnmap target.com
```
> 🔸 **Grepable Output** — سهل الفلترة بـ grep

```bash
nmap -oA scan_results target.com
```
> 🔸 **كل الأنواع** مرة وحدة — **.nmap + .xml + .gnmap**

---

## 8️⃣ Firewall Evasion — تجاوز الفايروول

```bash
nmap -f target.com
```
> 🔸 **علاش:** كيقسم الحزم لـ **fragments صغيرة** — صعب على الفايروول يفلترهم

```bash
nmap -D RND:10 target.com
```
> 🔸 **علاش:** كيزيد **10 عناوين IP وهمية** (Decoys) — صعب يعرفو شكون الحقيقي

```bash
nmap --source-port 53 target.com
```
> 🔸 **علاش:** كيخدم من **port 53** (DNS) — بزاف ديال الفايروولات كيسمحو بيه

```bash
nmap --data-length 25 target.com
```
> 🔸 **علاش:** كيزيد **داتا عشوائية** فالحزم باش ما يبانوش بحال scan

---

## 🏆 الأوامر المركبة — اللي كنستعملو فالحقيقة

```bash
nmap -sS -sV -O -T4 -p- target.com -oA full_scan
```
> 🔸 **الفحص الكامل الاحترافي:**
> SYN Scan + Version Detection + OS Detection + سرعة عالية + كل البورتات + حفظ النتائج

```bash
nmap -sS -sV -sC --script=vuln -T4 -p- target.com -oA vuln_scan
```
> 🔸 **فحص الثغرات الشامل:**
> كل شيء فالأمر السابق + سكريبتات افتراضية + كشف الثغرات

```bash
nmap -sU --top-ports 50 -sV target.com -oN udp_scan.txt
```
> 🔸 **فحص UDP سريع:**
> أهم 50 بورت UDP + كشف الخدمات

---
---

# 🔨 الأداة لي بنيناها: network_scanner.py

أداة Python كاملة كدير هاد الوظائف كاملين **أوتوماتيك**:
1. ✅ TCP Port Scanning (SYN-like connect scan)
2. ✅ Service Detection (Banner Grabbing)
3. ✅ كشف النظام عبر TTL Analysis
4. ✅ فحص متعدد الخيوط (Multi-threaded) — سريع بزاف
5. ✅ تقرير كامل يتحفظ فـ ملف JSON + TXT

### باش تشغلها:
```bash
python network_scanner.py
```
> من بعد غادي يطلب منك تدخل الهدف

```bash
python network_scanner.py 192.168.1.1 --ports 1-1000 --threads 200
```
> تقدر تحدد الهدف والبورتات وعدد الخيوط مباشرة

---

# 🎯 الخطوة الجاية

**الدرس 3: Vulnerability Analysis — تحليل الثغرات**
- شنو هي الثغرة
- CVE, CVSS, Exploit DB
- أدوات كشف الثغرات
- بناء أداة Vulnerability Scanner بـ Python
