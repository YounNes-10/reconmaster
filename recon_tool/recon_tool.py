#!/usr/bin/env python3
"""
🔍 ReconMaster - أداة جمع المعلومات الشاملة
==============================================
الدرس 1: Reconnaissance & Information Gathering
المؤلف: YNS (طالب Pentesting)

هاد الأداة كدير:
  1. WHOIS Lookup
  2. DNS Enumeration
  3. Subdomain Discovery (crt.sh)
  4. HTTP Headers Analysis
  5. تقرير شامل بالنتائج
"""

import socket
import json
import ssl
import sys
from urllib.request import urlopen, Request
from urllib.error import URLError
from datetime import datetime


# ═══════════════════════════════════════════
# 🎨 الألوان فـ Terminal
# ═══════════════════════════════════════════
class Colors:
    """ألوان باش نزينو الـ Output فـ Terminal"""
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    PURPLE = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def banner():
    """عرض البانر ديال الأداة"""
    print(f"""{Colors.CYAN}{Colors.BOLD}
    ╔══════════════════════════════════════════╗
    ║         🔍 ReconMaster v1.0             ║
    ║    أداة جمع المعلومات الشاملة           ║
    ║    Lesson 1: Reconnaissance             ║
    ╚══════════════════════════════════════════╝
    {Colors.RESET}""")


def print_section(title):
    """طباعة عنوان قسم"""
    print(f"\n{Colors.BOLD}{Colors.YELLOW}{'='*50}")
    print(f"  📌 {title}")
    print(f"{'='*50}{Colors.RESET}\n")


def print_info(label, value):
    """طباعة معلومة"""
    print(f"  {Colors.GREEN}[+]{Colors.RESET} {Colors.BOLD}{label}:{Colors.RESET} {value}")


def print_warning(message):
    """طباعة تحذير"""
    print(f"  {Colors.YELLOW}[!]{Colors.RESET} {message}")


def print_error(message):
    """طباعة خطأ"""
    print(f"  {Colors.RED}[-]{Colors.RESET} {message}")


# ═══════════════════════════════════════════
# 1️⃣ WHOIS Lookup
# ═══════════════════════════════════════════
def whois_lookup(domain):
    """
    WHOIS Lookup — جمع معلومات تسجيل الدومين
    
    شنو كدير هاد الفونكسيون:
    - كتكونيكتا مع سيرفر WHOIS
    - كتسيفط اسم الدومين
    - كتقرا الجواب وكترجعو
    
    💡 الشرح: WHOIS هو بروتوكول كيخدم على port 43
    كل TLD (.com, .org, .net) عندو سيرفر WHOIS خاص بيه
    """
    print_section("WHOIS Lookup")
    
    # سيرفر WHOIS لـ .com
    whois_server = "whois.verisign-grs.com"
    
    try:
        # 1. إنشاء اتصال TCP مع سيرفر WHOIS على port 43
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((whois_server, 43))
        
        # 2. إرسال اسم الدومين
        sock.send((domain + "\r\n").encode())
        
        # 3. قراءة الجواب
        response = b""
        while True:
            data = sock.recv(4096)
            if not data:
                break
            response += data
        
        sock.close()
        result = response.decode("utf-8", errors="ignore")
        
        # 4. استخراج المعلومات المهمة
        important_fields = [
            "Domain Name",
            "Registrar",
            "Creation Date",
            "Expiration Date",
            "Updated Date",
            "Name Server",
            "DNSSEC",
        ]
        
        whois_data = {}
        for line in result.split("\n"):
            for field in important_fields:
                if field.lower() in line.lower() and ":" in line:
                    key = line.split(":")[0].strip()
                    value = ":".join(line.split(":")[1:]).strip()
                    if key not in whois_data:
                        whois_data[key] = value
                    else:
                        # Name Servers ممكن يكونو بزاف
                        if isinstance(whois_data[key], list):
                            whois_data[key].append(value)
                        else:
                            whois_data[key] = [whois_data[key], value]
        
        # 5. عرض النتائج
        if whois_data:
            for key, value in whois_data.items():
                if isinstance(value, list):
                    print_info(key, ", ".join(value))
                else:
                    print_info(key, value)
        else:
            print_warning("ما لقينا حتى معلومة — ممكن الدومين محمي بـ WHOIS Privacy")
        
        return whois_data
        
    except socket.timeout:
        print_error("Timeout — السيرفر ما جاوبش")
        return {}
    except Exception as e:
        print_error(f"خطأ فـ WHOIS: {e}")
        return {}


# ═══════════════════════════════════════════
# 2️⃣ DNS Enumeration
# ═══════════════════════════════════════════
def dns_enumeration(domain):
    """
    DNS Enumeration — استخراج سجلات DNS
    
    شنو كدير:
    - كتحل الدومين لـ IP (A Record)
    - كتشوف MX Records (سيرفر الإيميل)
    - كتجمع أكبر قدر من المعلومات
    
    💡 الشرح: كل دومين عندو سجلات DNS مختلفة
    كل سجل كيعطينا معلومات مختلفة
    """
    print_section("DNS Enumeration")
    
    dns_data = {}
    
    # --- A Record (IPv4) ---
    try:
        ip_list = socket.getaddrinfo(domain, None, socket.AF_INET)
        ips = list(set([ip[4][0] for ip in ip_list]))
        dns_data["A"] = ips
        for ip in ips:
            print_info("A Record (IPv4)", ip)
    except socket.gaierror:
        print_error(f"ما قدرناش نحلو الدومين {domain}")
    
    # --- AAAA Record (IPv6) ---
    try:
        ip6_list = socket.getaddrinfo(domain, None, socket.AF_INET6)
        ips6 = list(set([ip[4][0] for ip in ip6_list]))
        dns_data["AAAA"] = ips6
        for ip in ips6:
            print_info("AAAA Record (IPv6)", ip)
    except socket.gaierror:
        print_warning("ما لقينا حتى IPv6 Record")
    
    # --- Reverse DNS ---
    if "A" in dns_data:
        for ip in dns_data["A"]:
            try:
                hostname = socket.gethostbyaddr(ip)
                dns_data["PTR"] = hostname[0]
                print_info("Reverse DNS (PTR)", hostname[0])
            except socket.herror:
                print_warning(f"ما لقينا Reverse DNS لـ {ip}")
    
    # --- MX Records (نستعملو DNS query يدوي) ---
    print_info("DNS Info", "استعمل 'dig' أو 'nslookup' فـ Terminal لباقي السجلات:")
    print(f"    {Colors.CYAN}dig {domain} MX{Colors.RESET}")
    print(f"    {Colors.CYAN}dig {domain} NS{Colors.RESET}")
    print(f"    {Colors.CYAN}dig {domain} TXT{Colors.RESET}")
    print(f"    {Colors.CYAN}dig {domain} SOA{Colors.RESET}")
    print(f"    {Colors.CYAN}dig axfr @ns1.{domain} {domain}  # Zone Transfer!{Colors.RESET}")
    
    return dns_data


# ═══════════════════════════════════════════
# 3️⃣ Subdomain Discovery (crt.sh)
# ═══════════════════════════════════════════
def subdomain_discovery(domain):
    """
    Subdomain Discovery باستعمال Certificate Transparency
    
    شنو كدير:
    - كتسيفط طلب لـ crt.sh
    - crt.sh فيه كل شهادات SSL اللي تصدرو
    - كل شهادة كتكون مرتبطة بـ subdomain
    
    💡 الشرح: كل مرة شركة كتشري شهادة SSL، كتتسجل فـ
    Certificate Transparency Log. هادشي public ويقدر أي واحد يشوفو.
    هادي طريقة Passive (ما كتتواصلش مع الهدف مباشرة!)
    """
    print_section("Subdomain Discovery (crt.sh)")
    
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    
    try:
        # إنشاء SSL context (باش نتجاوزو مشاكل الشهادات)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
        response = urlopen(req, timeout=15, context=ctx)
        data = json.loads(response.read().decode())
        
        # استخراج الـ subdomains
        for entry in data:
            name = entry.get("name_value", "")
            # ممكن يكون فيه بزاف ديال الأسماء فـ entry واحد
            for sub in name.split("\n"):
                sub = sub.strip().lower()
                if sub and "*" not in sub:  # تجاهل wildcard
                    subdomains.add(sub)
        
        # عرض النتائج
        if subdomains:
            sorted_subs = sorted(subdomains)
            print_info("عدد Subdomains اللي لقينا", str(len(sorted_subs)))
            print()
            for i, sub in enumerate(sorted_subs, 1):
                # محاولة حل الـ IP ديال كل subdomain
                try:
                    ip = socket.gethostbyname(sub)
                    print(f"    {Colors.GREEN}{i:3d}.{Colors.RESET} {sub} → {Colors.CYAN}{ip}{Colors.RESET}")
                except socket.gaierror:
                    print(f"    {Colors.YELLOW}{i:3d}.{Colors.RESET} {sub} → {Colors.RED}ما تحلش{Colors.RESET}")
        else:
            print_warning("ما لقينا حتى subdomain")
    
    except URLError as e:
        print_error(f"خطأ فالاتصال بـ crt.sh: {e}")
    except json.JSONDecodeError:
        print_error("خطأ فقراءة البيانات من crt.sh")
    except Exception as e:
        print_error(f"خطأ: {e}")
    
    return subdomains


# ═══════════════════════════════════════════
# 4️⃣ HTTP Headers Analysis
# ═══════════════════════════════════════════
def http_headers_analysis(domain):
    """
    تحليل HTTP Headers — معلومات مهمة بزاف!
    
    شنو كدير:
    - كتسيفط طلب HTTP للموقع
    - كتحلل الـ Headers اللي كيرجعهم السيرفر
    - كتقلب على معلومات حساسة
    
    💡 الشرح: HTTP Headers كيعطيونا معلومات على:
    - نوع السيرفر (Apache, Nginx, IIS...)
    - التقنيات المستعملة (PHP, ASP.NET...)
    - إعدادات الأمان (أو غيابها!)
    """
    print_section("HTTP Headers Analysis")
    
    results = {}
    
    for protocol in ["https", "http"]:
        url = f"{protocol}://{domain}"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
            response = urlopen(req, timeout=10, context=ctx)
            headers = dict(response.headers)
            
            print_info("URL", url)
            print_info("Status", str(response.status))
            print()
            
            # --- Headers مهمين ---
            
            # 🔍 Server Header — نوع السيرفر
            server = headers.get("Server", "غير موجود")
            print_info("Server", server)
            if server != "غير موجود":
                print(f"    {Colors.YELLOW}💡 عرفنا نوع السيرفر — نقدرو نقلبو على ثغرات خاصة بيه{Colors.RESET}")
            
            # 🔍 X-Powered-By — التقنية المستعملة
            powered_by = headers.get("X-Powered-By", "غير موجود")
            print_info("X-Powered-By", powered_by)
            if powered_by != "غير موجود":
                print(f"    {Colors.RED}⚠️  هاد الـ header خاصو يتحيد — كيكشف التقنية المستعملة!{Colors.RESET}")
            
            # 🔍 Security Headers — هل الموقع محمي؟
            print(f"\n  {Colors.BOLD}🛡️  فحص Security Headers:{Colors.RESET}")
            
            security_headers = {
                "X-Frame-Options": "حماية من Clickjacking",
                "X-Content-Type-Options": "حماية من MIME Sniffing",
                "X-XSS-Protection": "حماية من XSS (قديم)",
                "Strict-Transport-Security": "فرض HTTPS (HSTS)",
                "Content-Security-Policy": "حماية من XSS و Injection",
                "Referrer-Policy": "التحكم فمعلومات الـ Referrer",
                "Permissions-Policy": "التحكم فصلاحيات المتصفح",
            }
            
            for header, description in security_headers.items():
                if header in headers:
                    print(f"    {Colors.GREEN}✅ {header}{Colors.RESET}: {headers[header][:60]}")
                else:
                    print(f"    {Colors.RED}❌ {header}{Colors.RESET} — {description} — {Colors.RED}ناقص!{Colors.RESET}")
            
            results = headers
            break  # إذا HTTPS خدم، ما نحتاجوش HTTP
            
        except Exception as e:
            print_warning(f"{protocol} ما خدمش: {e}")
    
    return results


# ═══════════════════════════════════════════
# 📊 توليد التقرير
# ═══════════════════════════════════════════
def generate_report(domain, whois_data, dns_data, subdomains, headers):
    """توليد تقرير نصي بالنتائج"""
    print_section("📊 ملخص التقرير")
    
    report = f"""
╔══════════════════════════════════════════════════════╗
║              🔍 تقرير Reconnaissance                ║
╠══════════════════════════════════════════════════════╣
║  الهدف:    {domain:<40} ║
║  التاريخ:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):<40} ║
╠══════════════════════════════════════════════════════╣
║  📋 النتائج:                                        ║
║  • WHOIS Records:     {len(whois_data):<30} ║
║  • DNS Records:       {len(dns_data):<30} ║
║  • Subdomains:        {len(subdomains):<30} ║
║  • HTTP Headers:      {len(headers):<30} ║
╚══════════════════════════════════════════════════════╝
"""
    print(report)
    
    # حفظ التقرير فـ ملف
    filename = f"recon_report_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(f"Reconnaissance Report - {domain}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 50 + "\n\n")
            
            f.write("[WHOIS]\n")
            for k, v in whois_data.items():
                f.write(f"  {k}: {v}\n")
            
            f.write("\n[DNS]\n")
            for k, v in dns_data.items():
                f.write(f"  {k}: {v}\n")
            
            f.write("\n[SUBDOMAINS]\n")
            for sub in sorted(subdomains):
                f.write(f"  {sub}\n")
            
            f.write("\n[HTTP HEADERS]\n")
            for k, v in headers.items():
                f.write(f"  {k}: {v}\n")
        
        print_info("التقرير تحفظ فـ", filename)
    except Exception as e:
        print_error(f"ما قدرناش نحفظو التقرير: {e}")


# ═══════════════════════════════════════════
# 🚀 التشغيل الرئيسي
# ═══════════════════════════════════════════
def main():
    banner()
    
    # قراءة الهدف
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = input(f"  {Colors.BOLD}🎯 دخل الدومين (مثال: example.com): {Colors.RESET}")
    
    # تنظيف الدومين
    domain = domain.strip().lower()
    domain = domain.replace("http://", "").replace("https://", "").rstrip("/")
    
    print(f"\n  {Colors.BOLD}🎯 الهدف: {Colors.CYAN}{domain}{Colors.RESET}\n")
    print(f"  {Colors.PURPLE}⏳ بدا جمع المعلومات...{Colors.RESET}")
    
    # --- تشغيل كل الوحدات ---
    
    # 1. WHOIS
    whois_data = whois_lookup(domain)
    
    # 2. DNS
    dns_data = dns_enumeration(domain)
    
    # 3. Subdomains
    subdomains = subdomain_discovery(domain)
    
    # 4. HTTP Headers
    headers = http_headers_analysis(domain)
    
    # 5. التقرير
    generate_report(domain, whois_data, dns_data, subdomains, headers)
    
    print(f"\n  {Colors.GREEN}{Colors.BOLD}✅ تم جمع المعلومات بنجاح!{Colors.RESET}")
    print(f"  {Colors.CYAN}💡 الخطوة الجاية: استعمل المعلومات هادي فـ المرحلة 2 (Scanning){Colors.RESET}\n")


if __name__ == "__main__":
    main()
