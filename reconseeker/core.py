import socket, ssl, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

COMMON_SUBS=["www","mail","api","dev","staging","test","admin","portal","vpn","ftp","blog","shop","app","cdn","mx","ns1","ns2","webmail","remote","git"]
COMMON_PORTS=[21,22,25,53,80,110,143,443,465,587,993,995,3306,3389,5432,8080,8443]
COMMON_PATHS=["/robots.txt","/sitemap.xml","/.git/HEAD","/.env","/admin","/login","/wp-login.php","/phpinfo.php","/server-status","/.well-known/security.txt"]

def in_scope(host, scope):
    host=host.lower().strip().rstrip(".")
    for entry in scope:
        e=entry.lower().strip().lstrip("*.").rstrip(".")
        if host==e or host.endswith("."+e):
            return True
    return False

def resolve(host):
    try:
        infos=socket.getaddrinfo(host,None)
        return sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return []

def check_subdomains(domain, wordlist=None, resolver=resolve):
    found=[]
    for sub in (wordlist or COMMON_SUBS):
        host=f"{sub}.{domain}"
        ips=resolver(host)
        if ips: found.append({"host":host,"ips":ips})
    return found

def scan_ports(host, ports=None, timeout=1.0):
    def one(port):
        try:
            with socket.create_connection((host,port),timeout=timeout):
                return port
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=20) as ex:
        return sorted(p for p in ex.map(one, ports or COMMON_PORTS) if p)

SECURITY_HEADERS=["strict-transport-security","content-security-policy","x-frame-options","x-content-type-options","referrer-policy","permissions-policy"]

def http_check(url, timeout=5):
    req=urllib.request.Request(url,headers={"User-Agent":"ReconSeeker/1.0 (authorized recon)"})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            headers={k.lower():v for k,v in r.headers.items()}
            return {"url":url,"status":r.status,"server":headers.get("server",""),
                    "missing_headers":[h for h in SECURITY_HEADERS if h not in headers]}
    except urllib.error.HTTPError as e:
        headers={k.lower():v for k,v in e.headers.items()} if e.headers else {}
        return {"url":url,"status":e.code,"server":headers.get("server",""),
                "missing_headers":[h for h in SECURITY_HEADERS if h not in headers]}
    except Exception as e:
        return {"url":url,"status":None,"error":str(e)[:200]}

def check_paths(base, paths=None, checker=http_check):
    base=base.rstrip("/")
    out=[]
    for p in (paths or COMMON_PATHS):
        r=checker(base+p)
        if r.get("status") and r["status"] not in (404,):
            out.append({"path":p,"status":r["status"]})
    return out

def make_report(host, data):
    lines=[f"# Recon Report - {host}","",
           "AUTHORIZED USE ONLY - only scan systems you own or have written permission to test.","",
           f"## Resolved IPs",""]
    lines += [f"- {ip}" for ip in data.get("ips",[])] or ["- none"]
    lines += ["","## Subdomains found",""]
    lines += [f"- {s['host']} -> {', '.join(s['ips'])}" for s in data.get("subdomains",[])] or ["- none"]
    lines += ["","## Open ports",""]
    lines += [f"- {p}" for p in data.get("ports",[])] or ["- none in common set"]
    lines += ["","## HTTP",""]
    h=data.get("http",{})
    lines.append(f"- {h.get('url','')} status {h.get('status')} server {h.get('server','')}")
    if h.get("missing_headers"):
        lines.append(f"- Missing security headers: {', '.join(h['missing_headers'])}")
    lines += ["","## Interesting paths",""]
    lines += [f"- {p['path']} ({p['status']})" for p in data.get("paths",[])] or ["- none"]
    return "\n".join(lines)+"\n"
