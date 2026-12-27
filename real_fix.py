import sqlite3
import subprocess
import sys
from datetime import datetime

from graph import find_paths

# The only fixes this tool may run
ALLOWED = {
    ("app", 8080): ["pkill", "-x", "nc"],
    ("db", 8080): ["pkill", "-x", "nc"],
}

def run(host, *cmd):
    # Metasploitable is not a container: test from Kali on the same network
    prefix = [] if host == "meta" else ["docker", "exec", host]
    result = subprocess.run([*prefix, *cmd], capture_output=True)
    return result.returncode == 0

db = sqlite3.connect("lab.db")
ids = [r[0] for r in db.execute("SELECT id FROM findings WHERE status='open'")]
if not ids:
    raise SystemExit("No open findings. Run discover.py and import_findings.py")

# Use the finding given on the command line, or the best choke point
fid = sys.argv[1] if len(sys.argv) > 1 else min(
    ids, key=lambda f: len(find_paths(db, ignore=f)))
if fid not in ids:
    raise SystemExit(f"{fid} is not an open finding. Choose from: {', '.join(ids)}")
host, port = fid.split(":")
port = int(port)
if (host, port) not in ALLOWED:
    raise SystemExit(f"No approved fix exists for {fid}")

# Check from the previous machine on the path, not from Kali
src = db.execute("SELECT src FROM reach WHERE dst=?", (host,)).fetchone()[0]
ips = [r[0] for r in db.execute(
    "SELECT DISTINCT ip FROM services WHERE port=?", (port,))]
fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
own = subprocess.run(["docker", "inspect", "-f", fmt, host],
                     capture_output=True, text=True, check=True).stdout.split()
ip = next((i for i in ips if i in own and run(src, "ping", "-c1", "-W2", i)), None)
if ip is None:
    raise SystemExit(f"{src} cannot reach {host}, so the fix cannot be verified")

def port_open():
    return run(src, "nc", "-z", "-w", "2", ip, str(port))

if not port_open():
    raise SystemExit(f"{fid} is already closed. Run discover.py again")

print(f"BEFORE: {fid} is OPEN (checked from {'the internal network' if src == 'meta' else src})")
print(f"Paths: {len(find_paths(db))} -> {len(find_paths(db, ignore=fid))} expected")
approved = input("Stop this service? (yes/no): ").strip().lower() == "yes"
if approved:
    run(host, *ALLOWED[(host, port)])
still_open = port_open()
result = "rejected" if not approved else "failed" if still_open else "verified"

db.execute("""CREATE TABLE IF NOT EXISTS real_fixes
              (time TEXT, host TEXT, port INTEGER, result TEXT)""")
db.execute("INSERT INTO real_fixes VALUES (?,?,?,?)",
           (datetime.now().isoformat(timespec="seconds"), host, port, result))
db.commit()
print(f"AFTER: {fid} is {'OPEN' if still_open else 'CLOSED'}")
print("Result:", result)
