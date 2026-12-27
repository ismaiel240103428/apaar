"""Evaluate the 'before' scan and build a before/after report."""
import os
import sqlite3
from datetime import datetime
from html import escape

from graph import find_paths

GUIDE = "https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/"
ASSETS = {"10.10.10.10", "10.10.10.20", "10.10.20.20",
          "10.10.20.30", "10.10.30.30", "10.10.30.40"}
# Answer key from the Rapid7 guide, NOT from our own scan.
# Left out: 39292, 43729, 44813, 55852 (listed there as unknown high ports).
SERVICES = {21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524,
            2049, 2121, 3306, 3632, 5432, 5900, 6000, 6667, 6697, 8009, 8180, 8787}
WEAK = {21, 80, 139, 445, 512, 513, 514, 1524, 2049, 3306, 3632, 5432, 5900, 6667}


def connect(name):
    if not os.path.exists(name):
        raise SystemExit(f"{name} not found")
    return sqlite3.connect(name)


def read(name):
    db = connect(name)
    data = {
        "assets": {r[0] for r in db.execute("SELECT ip FROM assets")},
        "services": {r[0] for r in db.execute(
            "SELECT port FROM services WHERE ip='10.10.10.20'")},
        "findings": db.execute("""SELECT id, title, severity, exploitability,
            confidence, likelihood, source FROM findings WHERE status='open'
            ORDER BY likelihood DESC, id""").fetchall(),
        "paths": find_paths(db),
    }
    db.close()
    return data


def evaluate(before):
    weak = {int(f[0].split(":")[1]) for f in before["findings"]
            if f[0].startswith("meta:")}
    path = " -> app:8080 -> db:8080"
    tests = [
        ("Machines (addresses)", before["assets"], ASSETS),
        ("Services on Metasploitable", before["services"], SERVICES),
        ("Weak services on Metasploitable", weak, WEAK),
        ("Attack paths", {" -> ".join(p) for _, p in before["paths"]},
         {f"meta:{n}{path}" for n in WEAK}),
    ]
    rows = []
    for name, found, key in tests:
        good = len(found & key)
        show = lambda s: ", ".join(str(i) for i in sorted(s)) or "none"
        details = name != "Attack paths"
        rows.append((name,
                     f"{good / len(found):.0%}" if found else "n/a",
                     f"{good / len(key):.0%}",
                     show(key - found) if details else "same ports as above",
                     show(found - key) if details else "same ports as above"))
    return rows


def table(head, rows):
    cells = lambda tag, row: "".join(f"<{tag}>{escape(str(c))}</{tag}>" for c in row)
    return ("<table><tr>" + cells("th", head) + "</tr>"
            + "".join("<tr>" + cells("td", r) + "</tr>" for r in rows) + "</table>")


def build():
    before, after = read("lab-before.db"), read("lab.db")
    db = connect("lab.db")
    fixes = db.execute("SELECT * FROM real_fixes ORDER BY rowid").fetchall()
    db.close()
    top = lambda d: d["paths"][0][0] if d["paths"] else 0
    paths = lambda d: [(s, " -> ".join(p)) for s, p in d["paths"]]
    finding_head = ["Finding", "Problem", "Severity", "Exploitability",
                    "Confidence", "Likelihood", "Source"]
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Attack Path Analyzer report</title><style>
body{{font:15px/1.5 sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#1c2430;background:#fff}}
table{{border-collapse:collapse;width:100%;margin:12px 0 28px}}
th,td{{border:1px solid #cfd6df;padding:6px 9px;text-align:left;vertical-align:top}}
th{{background:#eef2f6}}h2{{margin-top:32px}}</style></head><body>
<h1>Attack Path Analyzer report</h1>
<p>Created {datetime.now():%Y-%m-%d %H:%M}</p>
<h2>Before and after</h2>
{table(["Measure", "Before", "After"], [
    ("Open attack paths", len(before["paths"]), len(after["paths"])),
    ("Highest path score", top(before), top(after)),
    ("Open rated findings", len(before["findings"]), len(after["findings"]))])}
<h2>Fixes</h2>{table(["Time", "Machine", "Port", "Result"], fixes)}
<h2>Accuracy of the first scan</h2>
{table(["What", "Precision", "Recall", "Missed", "Not in the key"], evaluate(before))}
<p>Metasploitable answer key: <a href="{GUIDE}">Rapid7 guide</a>. Its four
unknown high ports were left out. "Not in the key" does not always mean wrong:
the guide does not claim to list every weakness. A match means the service was
flagged, not that it was flagged for the same reason.</p>
<h2>Paths before</h2>{table(["Score", "Path"], paths(before))}
<h2>Paths after</h2>{table(["Score", "Path"], paths(after)) if after["paths"] else "<p>None.</p>"}
<h2>Residual risks</h2><p>Still open after the fix.</p>
{table(finding_head, after["findings"])}
<h2>Limits</h2><ul>
<li>CVEs are matched by software version and are not confirmed.</li>
<li>Paths are possible routes. No attack was carried out.</li>
<li>Exploitability and confidence weights are our own choice.</li>
<li>The app and db servers run harmless test services.</li></ul>
</body></html>"""


if __name__ == "__main__":
    print(f"{'':34}{'Precision':>10}{'Recall':>8}")
    for name, precision, recall, missed, extra in evaluate(read("lab-before.db")):
        print(f"{name:34}{precision:>10}{recall:>8}")
        print(f"   missed: {missed}\n   not in the key: {extra}")
    with open("report.html", "w", encoding="utf-8") as f:
        f.write(build())
    print("Saved report.html")
