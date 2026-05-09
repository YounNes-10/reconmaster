# 🔍 الدرس 1: Reconnaissance — جمع المعلومات

## شنو هو الـ Reconnaissance؟

الـ Reconnaissance (أو Recon) هو **أول خطوة** فأي عملية Pentest. قبل ما تهاجم شي هدف، خاصك تعرف عليه أكبر قدر ممكن من المعلومات.

> [!IMPORTANT]
> **القاعدة الذهبية:** كلما جمعتي معلومات أكثر، كلما كان الاختراق أسهل.
> الـ Pentester المحترف كيقضي **50-60%** من الوقت ديالو فالـ Recon!

---

## 📂 نوعين ديال الـ Recon

### 1. Passive Reconnaissance (جمع المعلومات السلبي)
> **ما كتتواصلش مباشرة مع الهدف** — الهدف ما كيعرفش بلي كتقلب عليه

| التقنية | الشرح | مثال |
|---------|-------|------|
| WHOIS Lookup | معلومات تسجيل الدومين | `whois example.com` |
| DNS Records | سجلات DNS ديال الموقع | `dig example.com` |
| Google Dorking | بحث متقدم فـ Google | `site:example.com filetype:pdf` |
| Shodan | البحث عن أجهزة مكشوفة | `shodan search apache` |
| Social Media | جمع معلومات من الشبكات الاجتماعية | LinkedIn, Twitter |
| Wayback Machine | نسخ قديمة ديال الموقع | `web.archive.org` |
| Certificate Transparency | شهادات SSL = subdomains | `crt.sh` |

### 2. Active Reconnaissance (جمع المعلومات النشط)
> **كتتواصل مباشرة مع الهدف** — ممكن يتم اكتشافك!

| التقنية | الشرح | مثال |
|---------|-------|------|
| Port Scanning | فحص البورتات المفتوحة | `nmap target.com` |
| Banner Grabbing | معرفة الخدمات الخدامة | `nc -v target.com 80` |
| Directory Bruteforce | البحث عن ملفات مخفية | `gobuster dir -u target.com` |
| Vulnerability Scanning | فحص الثغرات | `nikto -h target.com` |

> [!WARNING]
> **الفرق المهم:** Passive Recon = قانوني دائما ✅ | Active Recon = خاصك إذن ⚠️

---

## 🎯 الدرس العملي 1: WHOIS Lookup

### شنو هو WHOIS؟
WHOIS هو بروتوكول كيعطيك معلومات على مالك الدومين:
- اسم المالك
- الإيميل ديالو
- شركة الاستضافة
- تاريخ التسجيل والانتهاء
- Name Servers

### الأمر فـ Terminal:
```bash
whois example.com
```

### المعلومات اللي كنقلبو عليها:
```
Registrant Name: John Doe          ← مين سجل الدومين
Registrant Email: john@company.com ← إيميل المالك (مفيد للـ phishing)
Name Server: ns1.hosting.com       ← فين مستضاف الموقع
Creation Date: 2020-01-15          ← وقتاش تسجل
Expiry Date: 2025-01-15            ← واش قريب يتنهى؟
```

---

## 🎯 الدرس العملي 2: DNS Enumeration

### شنو هي DNS Records؟
كل دومين عندو سجلات DNS مختلفة:

| النوع | الشرح | علاش مهم للـ Pentester |
|-------|-------|----------------------|
| **A** | عنوان IPv4 | تعرف IP ديال السيرفر |
| **AAAA** | عنوان IPv6 | IP آخر ممكن يكون مكشوف |
| **MX** | سيرفر الإيميل | هجمات الإيميل |
| **NS** | Name Servers | DNS Zone Transfer |
| **TXT** | معلومات نصية | SPF, DKIM — معلومات مفيدة |
| **CNAME** | Alias | اكتشاف خدمات أخرى |
| **SOA** | معلومات الـ Zone | إيميل الأدمين |

### الأوامر:
```bash
# جميع السجلات
dig example.com ANY

# سجل محدد
dig example.com MX
dig example.com NS
dig example.com TXT

# DNS Zone Transfer (لو ما كانش محمي!)
dig axfr @ns1.example.com example.com

# أداة أخرى
host -t any example.com
nslookup -type=any example.com
```

> [!TIP]
> **DNS Zone Transfer** إذا نجح = كتاخد **كل** سجلات DNS ديال الدومين مرة وحدة!
> هادي ثغرة كلاسيكية خاص دائما تشيكيها.

---

## 🎯 الدرس العملي 3: Google Dorking

### شنو هو Google Dorking؟
هو استعمال **عوامل بحث متقدمة** فـ Google باش تلقى معلومات حساسة.

### أهم الـ Dorks:

```
# البحث فموقع محدد
site:target.com

# البحث على ملفات محددة
site:target.com filetype:pdf
site:target.com filetype:xlsx
site:target.com filetype:sql
site:target.com filetype:env
site:target.com filetype:log

# البحث على صفحات تسجيل الدخول
site:target.com inurl:login
site:target.com inurl:admin
site:target.com intitle:"index of"

# البحث على كلمات المرور المكشوفة
site:target.com intext:"password"
site:target.com filetype:txt "username" "password"

# البحث على ملفات الإعدادات
site:target.com filetype:xml
site:target.com filetype:conf
site:target.com filetype:cfg

# البحث على قواعد البيانات المكشوفة
site:target.com filetype:sql "insert into"
site:target.com inurl:phpmyadmin
```

### أمثلة واقعية خطيرة:
```
# ملفات .env مكشوفة (فيها API keys و passwords!)
filetype:env "DB_PASSWORD"

# كاميرات مراقبة مكشوفة
inurl:"/view/index.shtml"
intitle:"Live View / - AXIS"

# سيرفرات FTP مفتوحة
intitle:"index of" inurl:ftp

# ملفات backup
site:target.com filetype:bak
site:target.com filetype:old
```

> [!CAUTION]
> **Google Dorking قانوني** — أنت غير كتستعمل Google! ولكن ما تستغلش المعلومات اللي تلقى بدون إذن.

---

## 🎯 الدرس العملي 4: Subdomain Enumeration

### علاش Subdomains مهمين؟
- الشركات عندها subdomains منسية وما محميينش
- ممكن تلقى `dev.target.com` أو `staging.target.com` بثغرات
- كل subdomain = سطح هجوم جديد

### الطرق:

#### 1. باستعمال crt.sh (Certificate Transparency)
```bash
# فـ Browser
https://crt.sh/?q=%25.target.com

# فـ Terminal
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq '.[].name_value' | sort -u
```

#### 2. باستعمال Subfinder
```bash
subfinder -d target.com
```

#### 3. باستعمال Amass
```bash
amass enum -d target.com
```

#### 4. باستعمال Gobuster
```bash
gobuster dns -d target.com -w /usr/share/wordlists/subdomains.txt
```

---

## 🔨 المشروع العملي: بناء أداة Recon بـ Python!

دابا غادي نبنيو **أداة Recon كاملة** بـ Python اللي كدير:
1. ✅ WHOIS Lookup
2. ✅ DNS Enumeration
3. ✅ Subdomain Discovery (crt.sh)
4. ✅ HTTP Headers Analysis
5. ✅ تقرير كامل

> [!NOTE]
> شوف الملف `recon_tool.py` اللي غادي نبنيوه مع بعض!

---

## 📝 ملخص الدرس

| المفهوم | الأهمية |
|---------|---------|
| Passive vs Active Recon | فهم الفرق = أمان قانوني |
| WHOIS | أول خطوة دائما |
| DNS Enumeration | كشف البنية التحتية |
| Google Dorking | كنز المعلومات المجاني |
| Subdomain Enumeration | توسيع سطح الهجوم |

---

## ✅ واش فهمتي؟ سول راسك:
1. شنو الفرق بين Passive و Active Recon؟
2. شنو هي المعلومات اللي كتعطينا WHOIS؟
3. كتب Google Dork باش تلقى ملفات PDF فموقع معين
4. علاش DNS Zone Transfer خطير؟
5. كيفاش كتلقى subdomains ديال شركة؟
