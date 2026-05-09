# 🔍 ملخص الدرس 1: Reconnaissance — جمع المعلومات
> **التاريخ:** 07/05/2026
> **المؤلف:** YNS

---

## 📌 شنو هو الـ Reconnaissance؟

الـ Recon هو **أول خطوة** فأي عملية Pentest.
قبل ما تهاجم شي هدف → خاصك تعرف عليه أكبر قدر ممكن من المعلومات.

> ⚡ الـ Pentester المحترف كيقضي **50-60%** من الوقت ديالو فالـ Recon!

---

## 📂 نوعين ديال الـ Recon

### 🟢 1. Passive Recon (سلبي)
- **ما كتتواصلش مباشرة مع الهدف** — الهدف ما كيعرفش بلي كتقلب عليه
- ✅ **قانوني دائما**
- أمثلة: WHOIS, DNS, Google Dorking, crt.sh, Shodan

### 🔴 2. Active Recon (نشط)
- **كتتواصل مباشرة مع الهدف** — ممكن يكتشفوك!
- ⚠️ **خاصك إذن (Authorization)**
- أمثلة: Nmap, Nikto, Gobuster, Banner Grabbing

---
---

# 📋 كل الأوامر مشروحين

---

## 1️⃣ WHOIS — معلومات تسجيل الدومين

### شنو كدير؟
كتعطيك معلومات على شكون سجل الدومين: الاسم، الإيميل، الشركة، تاريخ التسجيل، Name Servers

### الأمر:
```bash
whois example.com
```

### شنو كنقلبو عليه فالنتيجة:
```
Registrant Name     → شكون سجل الدومين
Registrant Email    → إيميل المالك (مفيد للـ Phishing)
Name Server         → فين مستضاف الموقع
Creation Date       → وقتاش تسجل
Expiry Date         → واش قريب يتنهى (ممكن يتنسا ونأخدوه!)
```

---

## 2️⃣ DNS Enumeration — استخراج سجلات DNS

### أنواع السجلات:
```
A      → عنوان IPv4 ديال السيرفر
AAAA   → عنوان IPv6 (ممكن يكون مكشوف)
MX     → سيرفر الإيميل (هجمات الإيميل)
NS     → Name Servers (لـ Zone Transfer)
TXT    → معلومات نصية (SPF, DKIM)
CNAME  → Alias — اكتشاف خدمات أخرى
SOA    → معلومات الـ Zone + إيميل الأدمين
```

### الأوامر:

```bash
dig example.com ANY
```
> 🔸 **علاش:** كيجيب **كل** سجلات DNS ديال الدومين مرة وحدة

```bash
dig example.com A
```
> 🔸 **علاش:** كيعطيك عنوان **IPv4** ديال السيرفر

```bash
dig example.com AAAA
```
> 🔸 **علاش:** كيعطيك عنوان **IPv6** (ساعات كيكون مكشوف أكثر)

```bash
dig example.com MX
```
> 🔸 **علاش:** كيعطيك سيرفر **الإيميل** — مفيد لهجمات Email Spoofing

```bash
dig example.com NS
```
> 🔸 **علاش:** كيعطيك **Name Servers** — خاصك تعرفهم لـ Zone Transfer

```bash
dig example.com TXT
```
> 🔸 **علاش:** كيعطيك معلومات نصية مثل **SPF, DKIM** — معلومات مفيدة

```bash
dig example.com SOA
```
> 🔸 **علاش:** كيعطيك معلومات الـ Zone + **إيميل الأدمين**

```bash
dig axfr @ns1.example.com example.com
```
> 🔸 **علاش:** **Zone Transfer** — إلا نجح كتاخد **كل** سجلات DNS مرة وحدة! ثغرة كلاسيكية

### أدوات أخرى لنفس الغرض:
```bash
host -t any example.com
```
> 🔸 **علاش:** بديل لـ dig — أبسط وأسرع

```bash
nslookup -type=any example.com
```
> 🔸 **علاش:** بديل آخر — كيخدم حتى فـ Windows

---

## 3️⃣ Google Dorking — بحث متقدم فـ Google

### شنو هو؟
استعمال **عوامل بحث خاصة** فـ Google باش تلقى معلومات حساسة
**قانوني** ✅ — غير كتستعمل Google!

### الأوامر (كتكتبهم فـ Google):

```
site:target.com
```
> 🔸 **علاش:** كيعرض غير النتائج ديال **هاد الموقع بالذات**

```
site:target.com filetype:pdf
```
> 🔸 **علاش:** كيقلب على ملفات **PDF** فالموقع (ممكن فيهم معلومات حساسة)

```
site:target.com filetype:xlsx
```
> 🔸 **علاش:** كيقلب على ملفات **Excel** (ممكن فيهم بيانات)

```
site:target.com filetype:sql
```
> 🔸 **علاش:** كيقلب على ملفات **قاعدة البيانات** المكشوفة!

```
site:target.com filetype:env
```
> 🔸 **علاش:** كيقلب على ملفات **.env** — فيها **API keys و passwords!** 🔥

```
site:target.com filetype:log
```
> 🔸 **علاش:** كيقلب على ملفات **الـ logs** — ممكن فيهم أخطاء حساسة

```
site:target.com inurl:login
```
> 🔸 **علاش:** كيلقى **صفحات تسجيل الدخول**

```
site:target.com inurl:admin
```
> 🔸 **علاش:** كيلقى **لوحة الإدارة** ديال الموقع

```
site:target.com intitle:"index of"
```
> 🔸 **علاش:** كيلقى **مجلدات مفتوحة** بلا حماية — تقدر تشوف الملفات كاملين

```
site:target.com intext:"password"
```
> 🔸 **علاش:** كيقلب على صفحات فيها كلمة **password** مكتوبة

```
filetype:env "DB_PASSWORD"
```
> 🔸 **علاش:** كيقلب على ملفات .env فيها **كلمات سر قاعدة البيانات** مكشوفة

```
intitle:"index of" inurl:ftp
```
> 🔸 **علاش:** كيلقى **سيرفرات FTP مفتوحة** بلا حماية

```
site:target.com filetype:bak
```
> 🔸 **علاش:** كيقلب على ملفات **backup** — ممكن فيهم كود ولا بيانات

---

## 4️⃣ Subdomain Enumeration — اكتشاف الـ Subdomains

### علاش مهم؟
- الشركات عندها subdomains **منسية** وما محميينش
- ممكن تلقى `dev.target.com` أو `staging.target.com` بثغرات
- كل subdomain = **سطح هجوم جديد**

### الأوامر:

```bash
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq '.[].name_value' | sort -u
```
> 🔸 **علاش:** كيستعمل **Certificate Transparency** — كل شهادة SSL كتتسجل فـ log عام.
> كتلقى subdomains بدون ما تتواصل مع الهدف (**Passive!**)

```bash
subfinder -d target.com
```
> 🔸 **علاش:** أداة قوية كتجمع subdomains من **بزاف ديال المصادر** مرة وحدة (crt.sh, Shodan, VirusTotal...)

```bash
amass enum -d target.com
```
> 🔸 **علاش:** أقوى أداة لـ subdomain enumeration — كتستعمل تقنيات **متقدمة** (DNS brute-force + passive sources)

```bash
gobuster dns -d target.com -w /usr/share/wordlists/subdomains.txt
```
> 🔸 **علاش:** كتجرب **قائمة** ديال أسماء subdomains واحد بواحد (brute-force) — كتلقى subdomains اللي ما كاينينش فأي مصدر آخر

---

## 5️⃣ HTTP Headers Analysis — تحليل Headers

### علاش مهم؟
HTTP Headers كيكشفو ليك:
- **نوع السيرفر** (Apache, Nginx, IIS)
- **التقنية المستعملة** (PHP, ASP.NET)
- **إعدادات الأمان** (ولا غيابها!)

### الأمر:
```bash
curl -I https://target.com
```
> 🔸 **علاش:** كيعرض غير **الـ Headers** بلا ما يحمل الصفحة كاملة

### شنو كنقلبو عليه:
```
Server: Apache/2.4.41          → نوع السيرفر (نقلبو على ثغراتو!)
X-Powered-By: PHP/7.4          → التقنية المستعملة (⚠️ خاصو يتحيد!)
X-Frame-Options                → حماية من Clickjacking
X-Content-Type-Options          → حماية من MIME Sniffing
Strict-Transport-Security       → فرض HTTPS (HSTS)
Content-Security-Policy         → حماية من XSS و Injection
X-XSS-Protection               → حماية من XSS (قديم)
Referrer-Policy                 → التحكم فمعلومات الـ Referrer
Permissions-Policy              → التحكم فصلاحيات المتصفح
```

> ⚡ **كل Security Header ناقص = ثغرة محتملة!**

---
---

# 🔨 الأداة لي بنينا: recon_tool.py

أداة Python كاملة (457 سطر) كدير هاد الوظائف كاملين **أوتوماتيك**:
1. ✅ WHOIS Lookup (اتصال TCP على port 43)
2. ✅ DNS Enumeration (A, AAAA, PTR records)
3. ✅ Subdomain Discovery (عبر crt.sh)
4. ✅ HTTP Headers Analysis (فحص Security Headers)
5. ✅ تقرير كامل يتحفظ فـ ملف

### باش تشغلها:
```bash
python recon_tool.py
```
> من بعد غادي يطلب منك تدخل الدومين

```bash
python recon_tool.py example.com
```
> تقدر تعطيه الدومين مباشرة

---

# 🎯 الخطوة الجاية

**الدرس 2: Scanning & Enumeration**
- Nmap (فحص البورتات)
- Service Detection
- OS Fingerprinting
- بناء أداة Scanner بـ Python
