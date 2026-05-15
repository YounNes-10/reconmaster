#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║              🔎 Network Scanner — YNS Tools                  ║
║          أداة فحص الشبكة والبورتات والخدمات                  ║
║                    الدرس 2 — Scanning                        ║
╚══════════════════════════════════════════════════════════════╝

الوظائف:
  1. TCP Port Scanning (فحص البورتات)
  2. Service/Banner Detection (كشف الخدمات)
  3. OS Detection عبر TTL
  4. Multi-threaded (متعدد الخيوط = سريع)
  5. تقرير JSON + TXT

الاستعمال:
  python network_scanner.py
  python network_scanner.py 192.168.1.1
  python network_scanner.py 192.168.1.1 --ports 1-1000 --threads 200
"""

import socket
import sys
import json
import time
import struct
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ═══════════════════════════════════════════════════════════
# ألوان الطرفية
# ═══════════════════════════════════════════════════════════
class Colors:
    """ألوان باش النتائج تبان مزيان فالطرفية"""
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

# ═══════════════════════════════════════════════════════════
# البورتات المعروفة والخدمات ديالها
# ═══════════════════════════════════════════════════════════
KNOWN_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

# ═══════════════════════════════════════════════════════════
# البانر ديال الأداة
# ═══════════════════════════════════════════════════════════
def print_banner():
    """كيطبع البانر ديال الأداة"""
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════╗
║{Colors.GREEN}  ███╗   ██╗███████╗████████╗    ███████╗ ██████╗ █████╗ ███╗ {Colors.CYAN}║
║{Colors.GREEN}  ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████║{Colors.CYAN}║
║{Colors.GREEN}  ██╔██╗ ██║█████╗     ██║       ███████╗██║     ███████║██╔█║{Colors.CYAN}║
║{Colors.GREEN}  ██║╚██╗██║██╔══╝     ██║       ╚════██║██║     ██╔══██║██║║║{Colors.CYAN}║
║{Colors.GREEN}  ██║ ╚████║███████╗   ██║       ███████║╚██████╗██║  ██║████║{Colors.CYAN}║
║{Colors.GREEN}  ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚══╝{Colors.CYAN}║
║                                                              ║
║{Colors.WHITE}         🔎 Network Scanner v1.0 — by YNS                    {Colors.CYAN}║
║{Colors.DIM}         أداة فحص الشبكة — الدرس 2                           {Colors.CYAN}║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}
"""
    print(banner)

# ═══════════════════════════════════════════════════════════
# حل اسم الدومين → عنوان IP
# ═══════════════════════════════════════════════════════════
def resolve_target(target):
    """
    كيحول اسم الدومين لـ عنوان IP
    إلا كان IP مباشرة، كيرجعو كما هو
    """
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"  {Colors.CYAN}[DNS]{Colors.RESET} {target} → {Colors.GREEN}{ip}{Colors.RESET}")
        return ip
    except socket.gaierror:
        print(f"  {Colors.RED}[✗] ما قدرتش نحل الدومين: {target}{Colors.RESET}")
        return None

# ═══════════════════════════════════════════════════════════
# فحص بورت واحد
# ═══════════════════════════════════════════════════════════
def scan_port(ip, port, timeout=1.5):
    """
    كيفحص بورت واحد:
    - كيحاول يتصل عبر TCP
    - إلا نجح = البورت مفتوح
    - كيحاول يقرا البانر (معلومات الخدمة)
    """
    result = {
        "port": port,
        "state": "closed",
        "service": KNOWN_SERVICES.get(port, "unknown"),
        "banner": "",
    }
    
    try:
        # إنشاء socket TCP
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # محاولة الاتصال
        connection = sock.connect_ex((ip, port))
        
        if connection == 0:
            # ✅ البورت مفتوح!
            result["state"] = "open"
            
            # محاولة قراءة البانر (Banner Grabbing)
            try:
                # بعض الخدمات كيرسلو البانر تلقائيا
                sock.settimeout(2)
                
                # لـ HTTP، خاصنا نرسلو طلب أولا
                if port in [80, 8080, 8443, 443]:
                    sock.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
                elif port == 25:  # SMTP
                    pass  # كيرسل البانر تلقائيا
                elif port == 21:  # FTP
                    pass  # كيرسل البانر تلقائيا
                
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                if banner:
                    # ناخدو غير أول سطر
                    result["banner"] = banner.split("\n")[0][:100]
            except (socket.timeout, ConnectionError, OSError):
                pass
        
        sock.close()
        
    except (socket.timeout, ConnectionError, OSError):
        pass
    
    return result

# ═══════════════════════════════════════════════════════════
# كشف نظام التشغيل عبر TTL
# ═══════════════════════════════════════════════════════════
def detect_os_by_ttl(ip):
    """
    كيحاول يعرف نظام التشغيل عبر قيمة TTL:
    - TTL 64  → Linux/macOS
    - TTL 128 → Windows
    - TTL 255 → Network Device (Router/Switch)
    """
    try:
        # كنستعملو اتصال TCP بسيط ونشوفو TTL
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((ip, 80))  # نجربو port 80
        
        # ناخدو TTL من socket options
        ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
        sock.close()
        
        if ttl <= 64:
            return {"ttl": ttl, "os_guess": "Linux / macOS / Unix", "confidence": "متوسطة"}
        elif ttl <= 128:
            return {"ttl": ttl, "os_guess": "Windows", "confidence": "متوسطة"}
        else:
            return {"ttl": ttl, "os_guess": "Network Device (Router/Switch)", "confidence": "ضعيفة"}
    except Exception:
        return {"ttl": "N/A", "os_guess": "غير معروف", "confidence": "N/A"}

# ═══════════════════════════════════════════════════════════
# الفحص الرئيسي — Multi-threaded
# ═══════════════════════════════════════════════════════════
def run_scan(ip, ports, max_threads=100, timeout=1.5):
    """
    كيفحص بزاف ديال البورتات فنفس الوقت (Multi-threaded)
    — أسرع بكثير من الفحص واحد بواحد!
    """
    open_ports = []
    total = len(ports)
    scanned = 0
    
    print(f"\n  {Colors.YELLOW}[⏳] كنفحص {total} بورت بـ {max_threads} خيط...{Colors.RESET}\n")
    
    start_time = time.time()
    
    # كنستعملو ThreadPool باش نفحصو بزاف ديال البورتات فنفس الوقت
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        # كنرسلو كل البورتات للفحص
        futures = {
            executor.submit(scan_port, ip, port, timeout): port 
            for port in ports
        }
        
        # كنجمعو النتائج كل ما يكمل فحص
        for future in as_completed(futures):
            scanned += 1
            result = future.result()
            
            if result["state"] == "open":
                open_ports.append(result)
                port = result["port"]
                service = result["service"]
                banner = result["banner"]
                
                # كنطبعو البورت المفتوح فالحين
                banner_info = f" │ {Colors.DIM}{banner}{Colors.RESET}" if banner else ""
                print(f"  {Colors.GREEN}[✓]{Colors.RESET} Port {Colors.BOLD}{port:>5}{Colors.RESET}"
                      f" │ {Colors.CYAN}{service:<15}{Colors.RESET}{banner_info}")
            
            # Progress bar كل 10%
            if scanned % max(1, total // 10) == 0:
                pct = (scanned / total) * 100
                bar_len = 30
                filled = int(bar_len * scanned / total)
                bar = "█" * filled + "░" * (bar_len - filled)
                print(f"  {Colors.DIM}[{bar}] {pct:.0f}% ({scanned}/{total}){Colors.RESET}", end="\r")
    
    elapsed = time.time() - start_time
    
    # ترتيب البورتات المفتوحة
    open_ports.sort(key=lambda x: x["port"])
    
    return open_ports, elapsed

# ═══════════════════════════════════════════════════════════
# طباعة النتائج
# ═══════════════════════════════════════════════════════════
def print_results(target, ip, open_ports, elapsed, os_info):
    """كيطبع ملخص النتائج بشكل مرتب"""
    
    print(f"\n{'═' * 60}")
    print(f"  {Colors.BOLD}{Colors.GREEN}📊 ملخص الفحص{Colors.RESET}")
    print(f"{'═' * 60}")
    print(f"  {Colors.CYAN}الهدف:{Colors.RESET}         {target} ({ip})")
    print(f"  {Colors.CYAN}البورتات المفتوحة:{Colors.RESET} {Colors.GREEN}{len(open_ports)}{Colors.RESET}")
    print(f"  {Colors.CYAN}الوقت:{Colors.RESET}         {elapsed:.2f} ثانية")
    print(f"  {Colors.CYAN}نظام التشغيل:{Colors.RESET}  {os_info['os_guess']} (TTL: {os_info['ttl']})")
    print(f"{'═' * 60}")
    
    if open_ports:
        print(f"\n  {Colors.BOLD}{'PORT':<10} {'STATE':<10} {'SERVICE':<15} {'BANNER'}{Colors.RESET}")
        print(f"  {'─' * 55}")
        
        for p in open_ports:
            state_color = Colors.GREEN if p["state"] == "open" else Colors.RED
            print(f"  {p['port']:<10} {state_color}{p['state']:<10}{Colors.RESET} "
                  f"{Colors.CYAN}{p['service']:<15}{Colors.RESET} "
                  f"{Colors.DIM}{p['banner'][:40]}{Colors.RESET}")
    
    # ⚠️ تحذيرات أمنية
    security_warnings = []
    for p in open_ports:
        port = p["port"]
        if port == 23:
            security_warnings.append(f"⚠️  Port 23 (Telnet) مفتوح — بلا تشفير! استعمل SSH بدلو")
        if port == 21:
            security_warnings.append(f"⚠️  Port 21 (FTP) مفتوح — شوف واش Anonymous Login خدام")
        if port == 445:
            security_warnings.append(f"🔥 Port 445 (SMB) مفتوح — قلب على EternalBlue (MS17-010)")
        if port == 3389:
            security_warnings.append(f"⚠️  Port 3389 (RDP) مفتوح — هدف لـ Brute Force")
        if port == 6379:
            security_warnings.append(f"🔥 Port 6379 (Redis) مفتوح — غالبا بلا password!")
        if port == 27017:
            security_warnings.append(f"🔥 Port 27017 (MongoDB) مفتوح — غالبا مكشوف!")
        if port == 5900:
            security_warnings.append(f"⚠️  Port 5900 (VNC) مفتوح — ضعيف غالبا")
    
    if security_warnings:
        print(f"\n  {Colors.BOLD}{Colors.YELLOW}🔔 تحذيرات أمنية:{Colors.RESET}")
        for w in security_warnings:
            print(f"  {Colors.YELLOW}{w}{Colors.RESET}")
    
    print()

# ═══════════════════════════════════════════════════════════
# حفظ التقرير
# ═══════════════════════════════════════════════════════════
def save_report(target, ip, open_ports, elapsed, os_info):
    """كيحفظ التقرير فـ ملف JSON + TXT"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target.replace(".", "_").replace("/", "_")
    
    # ─── تقرير JSON ───
    report = {
        "scan_info": {
            "target": target,
            "ip": ip,
            "scan_date": datetime.now().isoformat(),
            "duration_seconds": round(elapsed, 2),
            "total_open_ports": len(open_ports),
        },
        "os_detection": os_info,
        "open_ports": open_ports,
    }
    
    json_file = f"scan_{safe_target}_{timestamp}.json"
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    
    # ─── تقرير TXT ───
    txt_file = f"scan_{safe_target}_{timestamp}.txt"
    with open(txt_file, "w", encoding="utf-8") as f:
        f.write(f"{'=' * 60}\n")
        f.write(f"  Network Scan Report — {target}\n")
        f.write(f"{'=' * 60}\n\n")
        f.write(f"  Target:      {target} ({ip})\n")
        f.write(f"  Date:        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  Duration:    {elapsed:.2f}s\n")
        f.write(f"  OS Guess:    {os_info['os_guess']} (TTL: {os_info['ttl']})\n")
        f.write(f"  Open Ports:  {len(open_ports)}\n\n")
        f.write(f"  {'PORT':<10} {'STATE':<10} {'SERVICE':<15} {'BANNER'}\n")
        f.write(f"  {'─' * 55}\n")
        for p in open_ports:
            f.write(f"  {p['port']:<10} {p['state']:<10} {p['service']:<15} {p['banner'][:40]}\n")
        f.write(f"\n{'=' * 60}\n")
    
    print(f"  {Colors.GREEN}[✓]{Colors.RESET} التقرير تحفظ فـ:")
    print(f"      📄 {Colors.CYAN}{json_file}{Colors.RESET}")
    print(f"      📄 {Colors.CYAN}{txt_file}{Colors.RESET}")
    
    return json_file, txt_file

# ═══════════════════════════════════════════════════════════
# تحليل البورتات من النص
# ═══════════════════════════════════════════════════════════
def parse_ports(port_string):
    """
    كيحول نص البورتات لقائمة:
    '80,443'       → [80, 443]
    '1-1000'       → [1, 2, ..., 1000]
    '80,443,8000-8100' → [80, 443, 8000, 8001, ..., 8100]
    """
    ports = set()
    for part in port_string.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

# ═══════════════════════════════════════════════════════════
# البرنامج الرئيسي
# ═══════════════════════════════════════════════════════════
def main():
    print_banner()
    
    # ─── معالجة المعطيات ───
    parser = argparse.ArgumentParser(
        description="🔎 Network Scanner — أداة فحص الشبكة",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="الهدف (IP أو دومين)")
    parser.add_argument("-p", "--ports", default="1-1024", help="البورتات (مثال: 1-1024 أو 80,443)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="عدد الخيوط (افتراضي: 100)")
    parser.add_argument("--timeout", type=float, default=1.5, help="مهلة الاتصال بالثواني")
    parser.add_argument("--top-ports", type=int, help="فحص أشهر N بورت")
    
    args = parser.parse_args()
    
    # إلا ما عطاش الهدف، نطلبوه
    target = args.target
    if not target:
        target = input(f"  {Colors.CYAN}[?]{Colors.RESET} دخل الهدف (IP أو دومين): ").strip()
        if not target:
            print(f"  {Colors.RED}[✗] خاصك تدخل هدف!{Colors.RESET}")
            sys.exit(1)
    
    # ─── حل الدومين ───
    print(f"\n  {Colors.BOLD}{'═' * 50}{Colors.RESET}")
    print(f"  {Colors.BOLD}🎯 الهدف: {Colors.GREEN}{target}{Colors.RESET}")
    print(f"  {Colors.BOLD}{'═' * 50}{Colors.RESET}\n")
    
    ip = resolve_target(target)
    if not ip:
        sys.exit(1)
    
    # ─── تحديد البورتات ───
    if args.top_ports:
        # أشهر البورتات
        top = sorted(KNOWN_SERVICES.keys())[:args.top_ports]
        ports = top
    else:
        ports = parse_ports(args.ports)
    
    # ─── كشف نظام التشغيل ───
    print(f"\n  {Colors.YELLOW}[⏳] كنحاول نكشف نظام التشغيل...{Colors.RESET}")
    os_info = detect_os_by_ttl(ip)
    print(f"  {Colors.GREEN}[✓]{Colors.RESET} OS Guess: {Colors.CYAN}{os_info['os_guess']}{Colors.RESET}")
    
    # ─── بدء الفحص ───
    open_ports, elapsed = run_scan(ip, ports, args.threads, args.timeout)
    
    # ─── عرض النتائج ───
    print_results(target, ip, open_ports, elapsed, os_info)
    
    # ─── حفظ التقرير ───
    if open_ports:
        save = input(f"  {Colors.CYAN}[?]{Colors.RESET} بغيت نحفظ التقرير؟ (y/n): ").strip().lower()
        if save in ["y", "yes", "ah", "نعم"]:
            save_report(target, ip, open_ports, elapsed, os_info)
    
    print(f"\n  {Colors.GREEN}[✓] الفحص كمل بنجاح!{Colors.RESET}\n")

if __name__ == "__main__":
    main()
