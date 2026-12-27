"""Scan the lab, rate every finding and save it all as a new scan."""
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from db import connect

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


def read_cves(text):
    """Return {CVE: score} from the output of the vulners script."""
    cves = {}
    for cve, score in CVE.findall(text + "\n"):
        cves[cve] = max(float(score), cves.get(cve, 0))
    return cves


def rate(host, port, name, version, text):
    """Return title, severity, exploitability, confidence and source, or None."""
    cves = read_cves(text)
    if cves:
        top = max(cves, key=cves.get)
        exploit = 1.0 if "*EXPLOIT*" in text else 0.6
        exact = re.search(r"\d", version) and " - " not in version
        return top, cves[top], exploit, 0.9 if exact else 0.5, "CVE match"
    if name in RULES:
        severity, title = RULES[name]
        return title, severity, 1.0, 0.9, "Our rule"
    if host in ALLOWED_PORTS and port not in ALLOWED_PORTS[host]:
        return "Service not allowed by policy", 5.0, 0.6, 0.9, "Our rule"
    return None


def read_services(xml):
    """Yield port, name, product, version and vulners text of each open port."""
    for p in ET.fromstring(xml).iterfind(".//port"):
        if p.find("state").get("state") != "open":
            continue
        s = p.find("service")
        s = s.attrib if s is not None else {}
        script = p.find("script[@id='vulners']")
        yield (int(p.get("portid")), s.get("name", ""), s.get("product", ""),
               s.get("version", ""), script.get("output") if script is not None else "")


def save(con, started, up, results):
    """Save one scan. results is {host: (ip, services)}. Returns id and unrated."""
    scan = con.execute(
        "INSERT INTO scans (started_at, finished_at, tool) VALUES (%s, %s, %s) RETURNING id",
        (started, datetime.now(timezone.utc), "Nmap -sV with vulners")).fetchone()[0]
    unrated = []
    with con.cursor() as cur:
        cur.executemany("INSERT INTO assets VALUES (%s, %s, %s)",
                        [(scan, ip, ASSETS[ip]) for ip in up])
        cur.executemany("INSERT INTO reach VALUES (%s, %s, %s)",
                        [(scan, src, dst) for src, dst in REACH])
        for host, (ip, services) in results.items():
            for port, name, product, version, text in services:
                cur.execute("INSERT INTO services VALUES (%s, %s, %s, %s, %s, %s)",
                            (scan, host, port, ip, name, f"{product} {version}".strip()))
                cur.executemany("INSERT INTO cves VALUES (%s, %s, %s, %s, %s)",
                                [(scan, host, port, c, v) for c, v in read_cves(text).items()])
                rating = rate(host, port, name, version, text)
                if rating is None:
                    unrated.append(f"{host}:{port} {name}")
                    continue
                title, severity, exploit, confidence, source = rating
                cur.execute(
                    "INSERT INTO findings VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (scan, f"{host}:{port}", host, port, f"{name}: {title}",
                     "Block or stop this service", severity, exploit, confidence,
                     round(severity / 10 * exploit * confidence, 3), source))
    con.commit()
    return scan, unrated


def main():
    started = datetime.now(timezone.utc)
    print("1/2 Finding machines...")
    up, targets = [], {}
    for h in ET.fromstring(nmap("-sn", "--exclude", KALI, *SUBNETS)).iterfind("host"):
        if h.find("status").get("state") != "up":
            continue
        ip = h.find("address[@addrtype='ipv4']").get("addr")
        if ip in ASSETS:
            up.append(ip)
        else:
            print("Unknown machine, skipped:", ip)
    for ip in sorted(up):
        if ASSETS[ip] != "attacker":
            targets.setdefault(ASSETS[ip], ip)
    missing = {"meta", "app", "db"} - set(targets)
    if missing:
        raise SystemExit("Not reachable: " + ", ".join(sorted(missing))
                         + ". Run join.sh and check Metasploitable's addresses")

    print("2/2 Checking services and CVEs (this takes a few minutes)...")
    results = {host: (ip, list(read_services(nmap("-sV", "--script", "vulners", ip))))
               for host, ip in targets.items()}
    with connect() as con:
        scan, unrated = save(con, started, up, results)
    print(f"Saved as scan {scan}: {sum(len(s) for _, s in results.values())} services")
    print("Need manual check:", ", ".join(unrated) or "none")


if __name__ == "__main__":
    main()
