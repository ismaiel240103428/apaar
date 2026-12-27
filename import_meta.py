import re
import sqlite3
import xml.etree.ElementTree as ET

# Dangerous by design, so version matching finds no CVE. Scores are OUR rating.
RULES = {
    "bindshell": (10.0, "Open root shell"),
    "telnet": (7.5, "Unencrypted remote login"),
    "exec": (7.5, "Old insecure remote command service"),
    "login": (7.5, "Old insecure remote login service"),
    "shell": (7.5, "Old insecure remote shell service"),
}
CVE = re.compile(r"^\s*(CVE-\d{4}-\d+)\s+(\d+(?:\.\d+)?)\s", re.M)

db = sqlite3.connect("lab.db")
db.executescript("""
DROP TABLE IF EXISTS meta_services;
DROP TABLE IF EXISTS meta_cves;
CREATE TABLE meta_services (port INTEGER, service TEXT, version TEXT,
                            score REAL, cves INTEGER, reason TEXT, source TEXT);
CREATE TABLE meta_cves (port INTEGER, cve TEXT, cvss REAL);
""")
for port in ET.parse("meta.xml").iterfind(".//port"):
    if port.find("state").get("state") != "open":
        continue
    num = int(port.get("portid"))
    s = port.find("service")
    s = s.attrib if s is not None else {}
    version = f"{s.get('product', '')} {s.get('version', '')}".strip()
    script = port.find("script[@id='vulners']")
    text = script.get("output") if script is not None else ""
    cves = {}
    for cve, score in CVE.findall(text + "\n"):
        cves[cve] = max(float(score), cves.get(cve, 0))
    db.executemany("INSERT INTO meta_cves VALUES (?,?,?)",
                   [(num, c, v) for c, v in cves.items()])
    if cves:
        top = max(cves, key=cves.get)
        rating = (cves[top], len(cves), top, "CVE match")
    elif s.get("name") in RULES:
        score, reason = RULES[s["name"]]
        rating = (score, 0, reason, "Our rule")
    else:
        rating = (None, 0, "Needs manual check", "Not rated")
    db.execute("INSERT INTO meta_services VALUES (?,?,?,?,?,?,?)",
               (num, s.get("name"), version, *rating))
db.commit()

print("Open services:", db.execute("SELECT COUNT(*) FROM meta_services").fetchone()[0])
print("Unique CVEs:  ", db.execute("SELECT COUNT(DISTINCT cve) FROM meta_cves").fetchone()[0])
print("Top ways in:")
for row in db.execute("""SELECT port, service, score, cves, reason, source
                         FROM meta_services WHERE score IS NOT NULL
                         ORDER BY score DESC, cves DESC LIMIT 8"""):
    print("  ", *row, sep="  ")
