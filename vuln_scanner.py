#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           🛡️ Vulnerability Scanner — YNS Tools               ║
║         أداة فحص الثغرات — الدرس 3                           ║
╚══════════════════════════════════════════════════════════════╝

الاستعمال:
  python vuln_scanner.py
  python vuln_scanner.py target.com
  python vuln_scanner.py target.com --ports 1-1000
"""

import socket
import ssl
import sys
import json
import time
import argparse
import urllib.request
import urllib.parse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ═══════════════════ ألوان ═══════════════════
class C:
    R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"
    M="\033[95m"; CN="\033[96m"; W="\033[97m"; BLD="\033[1m"
    DIM="\033[2m"; RST="\033[0m"

KNOWN_SERVICES = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
    110:"POP3",135:"MSRPC",139:"NetBIOS",143:"IMAP",443:"HTTPS",
    445:"SMB",993:"IMAPS",1433:"MSSQL",3306:"MySQL",3389:"RDP",
    5432:"PostgreSQL",5900:"VNC",6379:"Redis",8080:"HTTP-Proxy",
    8443:"HTTPS-Alt",27017:"MongoDB",
}

# ثغرات معروفة مع CVE
KNOWN_VULNS = {
    "vsftpd 2.3.4": {"cve":"CVE-2011-2523","severity":"Critical","cvss":10.0,
        "desc":"Backdoor فـ vsftpd 2.3.4 — كيفتح shell على port 6200"},
    "openssh 7.": {"cve":"CVE-2018-15473","severity":"Medium","cvss":5.3,
        "desc":"Username Enumeration — تقدر تعرف المستخدمين الموجودين"},
    "apache/2.4.49": {"cve":"CVE-2021-41773","severity":"Critical","cvss":9.8,
        "desc":"Path Traversal + RCE — تقدر تقرا ملفات السيرفر!"},
    "apache/2.4.50": {"cve":"CVE-2021-42013","severity":"Critical","cvss":9.8,
        "desc":"تجاوز الإصلاح ديال CVE-2021-41773"},
    "nginx/1.": {"cve":"CVE-2021-23017","severity":"High","cvss":7.7,
        "desc":"DNS Resolver vulnerability فـ Nginx"},
    "php/5.": {"cve":"CVE-2019-11043","severity":"Critical","cvss":9.8,
        "desc":"RCE فـ PHP-FPM — إصدار قديم بزاف!"},
    "php/7.0": {"cve":"CVE-2019-11043","severity":"High","cvss":8.1,
        "desc":"PHP إصدار قديم فيه ثغرات متعددة"},
    "proftpd 1.3.5": {"cve":"CVE-2015-3306","severity":"Critical","cvss":10.0,
        "desc":"Remote Code Execution فـ ProFTPD"},
    "microsoft-iis/6": {"cve":"CVE-2017-7269","severity":"Critical","cvss":9.8,
        "desc":"Buffer Overflow فـ IIS 6.0 — RCE!"},
}

SECURITY_HEADERS = [
    "strict-transport-security","content-security-policy","x-frame-options",
    "x-content-type-options","x-xss-protection","referrer-policy",
    "permissions-policy",
]

def print_banner():
    print(f"""
{C.CN}╔══════════════════════════════════════════════════════════╗
{C.CN}║{C.G}  ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗                   {C.CN}║
{C.CN}║{C.G}  ██║   ██║██║   ██║██║     ████╗  ██║                   {C.CN}║
{C.CN}║{C.G}  ██║   ██║██║   ██║██║     ██╔██╗ ██║                   {C.CN}║
{C.CN}║{C.G}  ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║                   {C.CN}║
{C.CN}║{C.G}   ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║ Scanner           {C.CN}║
{C.CN}║{C.G}    ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝                  {C.CN}║
{C.CN}║{C.W}         🛡️ Vulnerability Scanner v1.0 — by YNS           {C.CN}║
{C.CN}╚══════════════════════════════════════════════════════════╝{C.RST}
""")

def resolve_target(target):
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"  {C.CN}[DNS]{C.RST} {target} → {C.G}{ip}{C.RST}")
        return ip
    except socket.gaierror:
        print(f"  {C.R}[✗] ما قدرتش نحل الدومين: {target}{C.RST}")
        return None

def scan_port(ip, port, timeout=2):
    """فحص بورت + Banner Grabbing"""
    result = {"port":port,"state":"closed","service":KNOWN_SERVICES.get(port,"unknown"),"banner":""}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) == 0:
            result["state"] = "open"
            try:
                sock.settimeout(3)
                if port in [80,8080,8443,443]:
                    sock.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
                banner = sock.recv(1024).decode("utf-8",errors="ignore").strip()
                if banner:
                    result["banner"] = banner.split("\n")[0][:120]
            except: pass
        sock.close()
    except: pass
    return result

def check_known_vulns(banner):
    """كيقلب على ثغرات معروفة فالبانر"""
    vulns = []
    banner_lower = banner.lower()
    for pattern, info in KNOWN_VULNS.items():
        if pattern.lower() in banner_lower:
            vulns.append(info)
    return vulns

def search_nvd(keyword):
    """البحث فـ NVD API على CVEs"""
    try:
        encoded = urllib.parse.quote(keyword)
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded}&resultsPerPage=5"
        req = urllib.request.Request(url, headers={"User-Agent":"VulnScanner/1.0"})
        resp = urllib.request.urlopen(req, timeout=10)
        data = json.loads(resp.read().decode())
        results = []
        for item in data.get("vulnerabilities", [])[:5]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "N/A")
            desc_list = cve.get("descriptions", [])
            desc = next((d["value"] for d in desc_list if d["lang"]=="en"), "N/A")[:100]
            metrics = cve.get("metrics", {})
            cvss = "N/A"
            for key in ["cvssMetricV31","cvssMetricV30","cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    cvss = metrics[key][0].get("cvssData",{}).get("baseScore","N/A")
                    break
            results.append({"cve":cve_id,"cvss":cvss,"description":desc})
        return results
    except:
        return []

def check_http_security(target, port=80):
    """فحص Security Headers ديال HTTP"""
    results = {"url":"","missing_headers":[],"found_headers":[],"server":"","powered_by":""}
    try:
        proto = "https" if port == 443 else "http"
        url = f"{proto}://{target}:{port}"
        results["url"] = url
        req = urllib.request.Request(url, headers={"User-Agent":"VulnScanner/1.0"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        resp = urllib.request.urlopen(req, timeout=5, context=ctx)
        headers = {k.lower():v for k,v in resp.headers.items()}
        results["server"] = headers.get("server","N/A")
        results["powered_by"] = headers.get("x-powered-by","N/A")
        for h in SECURITY_HEADERS:
            if h in headers:
                results["found_headers"].append(h)
            else:
                results["missing_headers"].append(h)
    except: pass
    return results

def check_ssl(target, port=443):
    """فحص SSL/TLS"""
    info = {"supported":False,"version":"N/A","cipher":"N/A","cert_subject":"N/A",
            "cert_issuer":"N/A","cert_expires":"N/A","issues":[]}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                info["supported"] = True
                info["version"] = ssock.version()
                info["cipher"] = ssock.cipher()[0]
                cert = ssock.getpeercert(True)
                if cert:
                    x509 = ssl.DER_cert_to_PEM_cert(cert)
                    info["cert_subject"] = str(ssock.getpeercert()) if ssock.getpeercert() else "N/A"
                if info["version"] in ["SSLv3","TLSv1","TLSv1.1"]:
                    info["issues"].append(f"⚠️ إصدار قديم: {info['version']} — غير آمن!")
    except: pass
    return info

def run_scan(ip, ports, threads=100):
    open_ports = []
    total = len(ports)
    print(f"\n  {C.Y}[⏳] كنفحص {total} بورت...{C.RST}\n")
    start = time.time()
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, ip, p): p for p in ports}
        done = 0
        for f in as_completed(futures):
            done += 1
            r = f.result()
            if r["state"] == "open":
                open_ports.append(r)
                b = f" │ {C.DIM}{r['banner'][:50]}{C.RST}" if r["banner"] else ""
                print(f"  {C.G}[✓]{C.RST} Port {C.BLD}{r['port']:>5}{C.RST} │ {C.CN}{r['service']:<12}{C.RST}{b}")
            if done % max(1, total//10) == 0:
                print(f"  {C.DIM}[{'█'*int(30*done/total)}{'░'*(30-int(30*done/total))}] {done*100//total}%{C.RST}", end="\r")
    open_ports.sort(key=lambda x: x["port"])
    return open_ports, time.time() - start

def parse_ports(s):
    ports = set()
    for p in s.split(","):
        p = p.strip()
        if "-" in p:
            a,b = p.split("-"); ports.update(range(int(a),int(b)+1))
        else: ports.add(int(p))
    return sorted(ports)

def save_report(target, ip, results):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = target.replace(".","_")
    fn = f"vuln_{safe}_{ts}.json"
    with open(fn,"w",encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False, default=str)
    fn2 = f"vuln_{safe}_{ts}.txt"
    with open(fn2,"w",encoding="utf-8") as f:
        f.write(f"{'='*60}\n  Vulnerability Scan Report — {target}\n{'='*60}\n\n")
        f.write(f"  Target: {target} ({ip})\n  Date: {datetime.now()}\n\n")
        for v in results.get("vulnerabilities",[]):
            f.write(f"  [{v['severity']}] {v['cve']} (CVSS: {v['cvss']})\n")
            f.write(f"    Port: {v.get('port','N/A')} | Service: {v.get('service','N/A')}\n")
            f.write(f"    {v['desc']}\n\n")
        mh = results.get("http_security",{}).get("missing_headers",[])
        if mh:
            f.write(f"\n  Missing Security Headers:\n")
            for h in mh: f.write(f"    ⚠️ {h}\n")
    print(f"  {C.G}[✓]{C.RST} التقرير: {C.CN}{fn}{C.RST} + {C.CN}{fn2}{C.RST}")

def main():
    print_banner()
    parser = argparse.ArgumentParser(description="🛡️ Vulnerability Scanner")
    parser.add_argument("target", nargs="?")
    parser.add_argument("-p","--ports", default="1-1024")
    parser.add_argument("-t","--threads", type=int, default=100)
    args = parser.parse_args()

    target = args.target or input(f"  {C.CN}[?]{C.RST} دخل الهدف: ").strip()
    if not target: print(f"  {C.R}[✗] خاصك تدخل هدف!{C.RST}"); sys.exit(1)

    print(f"\n  {C.BLD}{'═'*50}{C.RST}")
    print(f"  {C.BLD}🎯 الهدف: {C.G}{target}{C.RST}")
    print(f"  {C.BLD}{'═'*50}{C.RST}")

    ip = resolve_target(target)
    if not ip: sys.exit(1)

    ports = parse_ports(args.ports)
    open_ports, elapsed = run_scan(ip, ports, args.threads)

    all_vulns = []
    # ─── فحص الثغرات المعروفة ───
    print(f"\n  {C.Y}[⏳] كنقلب على ثغرات معروفة...{C.RST}")
    for p in open_ports:
        banner = p["banner"]
        if banner:
            found = check_known_vulns(banner)
            for v in found:
                v["port"] = p["port"]; v["service"] = p["service"]; v["banner"] = banner
                all_vulns.append(v)
                sev_color = C.R if v["cvss"]>=9 else C.Y if v["cvss"]>=7 else C.CN
                print(f"  {C.R}[!]{C.RST} {sev_color}{v['cve']}{C.RST} (CVSS: {v['cvss']}) "
                      f"Port {p['port']} — {v['desc'][:60]}")

    # ─── NVD API Search ───
    print(f"\n  {C.Y}[⏳] كنقلب فـ NVD...{C.RST}")
    for p in open_ports:
        if p["banner"]:
            keyword = p["banner"].split("/")[0].split(" ")[0] if "/" in p["banner"] else p["service"]
            nvd = search_nvd(keyword)
            for v in nvd[:2]:
                print(f"  {C.CN}[NVD]{C.RST} {v['cve']} (CVSS:{v['cvss']}) {v['description'][:50]}...")

    # ─── HTTP Security ───
    http_sec = {}
    web_ports = [p["port"] for p in open_ports if p["port"] in [80,443,8080,8443]]
    if web_ports:
        print(f"\n  {C.Y}[⏳] كنفحص Security Headers...{C.RST}")
        http_sec = check_http_security(target, web_ports[0])
        if http_sec.get("missing_headers"):
            for h in http_sec["missing_headers"]:
                print(f"  {C.Y}[⚠]{C.RST} Header ناقص: {C.CN}{h}{C.RST}")
                all_vulns.append({"cve":"N/A","severity":"Low","cvss":3.0,
                    "desc":f"Missing: {h}","port":web_ports[0],"service":"HTTP"})

    # ─── SSL Check ───
    ssl_info = {}
    if 443 in [p["port"] for p in open_ports]:
        print(f"\n  {C.Y}[⏳] كنفحص SSL/TLS...{C.RST}")
        ssl_info = check_ssl(target)
        if ssl_info.get("issues"):
            for i in ssl_info["issues"]:
                print(f"  {C.R}[!]{C.RST} {i}")

    # ─── ملخص ───
    crit = sum(1 for v in all_vulns if v.get("cvss",0)>=9)
    high = sum(1 for v in all_vulns if 7<=v.get("cvss",0)<9)
    med = sum(1 for v in all_vulns if 4<=v.get("cvss",0)<7)
    low = sum(1 for v in all_vulns if v.get("cvss",0)<4)

    print(f"\n{'═'*60}")
    print(f"  {C.BLD}{C.G}📊 ملخص الفحص{C.RST}")
    print(f"{'═'*60}")
    print(f"  البورتات المفتوحة: {C.G}{len(open_ports)}{C.RST}")
    print(f"  الثغرات: {C.R}Critical:{crit}{C.RST} | {C.Y}High:{high}{C.RST} | {C.CN}Medium:{med}{C.RST} | {C.DIM}Low:{low}{C.RST}")
    print(f"  الوقت: {elapsed:.1f}s")
    print(f"{'═'*60}")

    report = {"target":target,"ip":ip,"date":str(datetime.now()),
              "open_ports":open_ports,"vulnerabilities":all_vulns,
              "http_security":http_sec,"ssl":ssl_info}

    if all_vulns or open_ports:
        s = input(f"\n  {C.CN}[?]{C.RST} بغيت نحفظ التقرير؟ (y/n): ").strip().lower()
        if s in ["y","yes","ah"]: save_report(target, ip, report)

    print(f"\n  {C.G}[✓] الفحص كمل!{C.RST}\n")

if __name__ == "__main__":
    main()
