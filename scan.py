"""Scan the joined lab and rate every finding."""
import re
import sqlite3
import subprocess
import xml.etree.ElementTree as ET

SUBNETS = ["10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24"]
KALI = "10.10.10.1,10.10.20.1,10.10.30.1"
ASSETS = {
    "10.10.10.10": "attacker",
    "10.10.10.20": "meta", "10.10.20.20": "meta",
    "10.10.20.30": "app", "10.10.30.30": "app",
    "10.10.30.40": "db",
}
REACH = [("attacker", "meta"), ("meta", "app"), ("app", "db")]  # from our tests
ALLOWED_PORTS = {"app": set(), "db": set()}  # any other open port is a finding
# Severity for services with no CVE. OUR rating, not CVSS.
RULES = {
    "bindshell": (10.0, "Open root shell"),
    "telnet": (7.5, "Unencrypted remote login"),
    "exec": (7.5, "Old insecure remote command service"),
    "login": (7.5, "Old insecure remote login service"),
    "shell": (7.5, "Old insecure remote shell service"),
}
CVE = re.compile(r"^\s*(CVE-\d{4}-\d+)\s+(\d+(?:\.\d+)?)\s", re.M)


def nmap(*args):
    r = subprocess.run(["nmap", *args, "-oX", "-"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("Nmap failed: " + r.stderr)
    return r.stdout


def rate(host, num, name, version, text):
    """Return title, severity, exploitability, confidence, cves, source."""
    cves = {c: float(s) for c, s in CVE.findall(text + "\n")}
    if cves:
        top = max(cves, key=cves.get)
        exploit = 1.0 if "*EXPLOIT*" in text else 0.6
        exact = re.search(r"\d", version) and " - " not in version
        return top, cves[top], exploit, 0.9 if exact else 0.5, len(cves), "CVE match"
    if name in RULES:
        severity, title = RULES[name]
        return title, severity, 1.0, 0.9, 0, "Our rule"
    if host in ALLOWED_PORTS and num not in ALLOWED_PORTS[host]:
        return "Service not allowed by policy", 5.0, 0.6, 0.9, 0, "Our rule"
    return None


print("1/2 Finding machines...")
up = []
for h in ET.fromstring(nmap("-sn", "--exclude", KALI, *SUBNETS)).iterfind("host"):
    if h.find("status").get("state") == "up":
        up.append(h.find("address[@addrtype='ipv4']").get("addr"))
targets = {}
for ip in sorted(up):
    if ip not in ASSETS:
        print("Unknown machine, skipped:", ip)
    elif ASSETS[ip] != "attacker":
        targets.setdefault(ASSETS[ip], ip)
missing = {"meta", "app", "db"} - set(targets)
if missing:
    raise SystemExit("Not reachable: " + ", ".join(sorted(missing))
                     + ". Run join.sh and check Metasploitable's addresses")

print("2/2 Checking services and CVEs (this takes a few minutes)...")
services, findings, unrated = [], [], []
for host, ip in targets.items():
    xml = nmap("-sV", "--script", "vulners", ip)
    if host == "meta":
        with open("meta.xml", "w") as f:
            f.write(xml)
    for p in ET.fromstring(xml).iterfind(".//port"):
        if p.find("state").get("state") != "open":
            continue
        num = int(p.get("portid"))
        s = p.find("service")
        s = s.attrib if s is not None else {}
        name, version = s.get("name", ""), s.get("version", "")
        services.append((ip, num, name, s.get("product"), version))
        script = p.find("script[@id='vulners']")
        text = script.get("output") if script is not None else ""
        rating = rate(host, num, name, version, text)
        if rating is None:
            unrated.append(f"{host}:{num} {name}")
            continue
        title, severity, exploit, confidence, cves, source = rating
        likelihood = round(severity / 10 * exploit * confidence, 3)
        findings.append((f"{host}:{num}", host, f"{name}: {title}", likelihood,
                         "Block or stop this service", "open",
                         severity, exploit, confidence, cves, source))

db = sqlite3.connect("lab.db")
db.executescript("""
DROP TABLE IF EXISTS assets; DROP TABLE IF EXISTS services;
DROP TABLE IF EXISTS reach; DROP TABLE IF EXISTS findings;
CREATE TABLE assets (ip TEXT PRIMARY KEY);
CREATE TABLE services (ip TEXT, port INTEGER, name TEXT, product TEXT, version TEXT);
CREATE TABLE reach (src TEXT, dst TEXT);
CREATE TABLE findings (id TEXT PRIMARY KEY, host TEXT, title TEXT, likelihood REAL,
    fix TEXT, status TEXT, severity REAL, exploitability REAL, confidence REAL,
    cves INTEGER, source TEXT);
""")
db.executemany("INSERT INTO assets VALUES (?)", [(i,) for i in up])
db.executemany("INSERT INTO services VALUES (?,?,?,?,?)", services)
db.executemany("INSERT INTO reach VALUES (?,?)", REACH)
db.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)", findings)
db.commit()
print(f"Done: {len(services)} services, {len(findings)} rated findings")
print("Need manual check:", ", ".join(unrated) or "none")
