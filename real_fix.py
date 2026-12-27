"""Apply one approved fix, then check the port again."""
import subprocess
import sys

from db import connect, latest_scan
from graph import find_paths

# The only fixes this tool may run
ALLOWED = {
    ("app", 8080): ["pkill", "-x", "nc"],
    ("db", 8080): ["pkill", "-x", "nc"],
}


def run(host, *cmd):
    # Metasploitable is not a container: test from Kali on the same network
    prefix = [] if host == "meta" else ["docker", "exec", host]
    return subprocess.run([*prefix, *cmd], capture_output=True).returncode == 0


def main():
    con = connect()
    scan = latest_scan(con)
    ids = [r[0] for r in con.execute(
        "SELECT id FROM findings WHERE scan_id = %s ORDER BY id", (scan,))]
    if not ids:
        raise SystemExit("No open findings. Run scan.py first")

    # Use the finding given on the command line, or the best choke point
    fid = sys.argv[1] if len(sys.argv) > 1 else min(
        ids, key=lambda f: len(find_paths(con, scan, ignore=f)))
    if fid not in ids:
        raise SystemExit(f"{fid} is not an open finding. Choose from: {', '.join(ids)}")
    host, port = fid.split(":")
    port = int(port)
    if (host, port) not in ALLOWED:
        raise SystemExit(f"No approved fix exists for {fid}")

    # Check from the previous machine on the path
    src = con.execute("SELECT src FROM reach WHERE scan_id = %s AND dst = %s",
                      (scan, host)).fetchone()[0]
    ip = con.execute("""SELECT ip FROM services
                        WHERE scan_id = %s AND host = %s AND port = %s""",
                     (scan, host, port)).fetchone()[0]
    con.commit()  # do not hold a transaction open while waiting for an answer
    if not run(src, "ping", "-c1", "-W2", ip):
        raise SystemExit(f"{src} cannot reach {host}, so the fix cannot be verified")

    def port_open():
        return run(src, "nc", "-z", "-w", "2", ip, str(port))

    if not port_open():
        raise SystemExit(f"{fid} is already closed. Scan again")

    print(f"BEFORE: {fid} is OPEN "
          f"(checked from {'the internal network' if src == 'meta' else src})")
    print(f"Paths: {len(find_paths(con, scan))} -> "
          f"{len(find_paths(con, scan, ignore=fid))} expected")
    con.commit()
    approved = input("Stop this service? (yes/no): ").strip().lower() == "yes"
    if approved:
        run(host, *ALLOWED[(host, port)])
    still_open = port_open()
    result = "rejected" if not approved else "failed" if still_open else "verified"
    con.execute("INSERT INTO fixes (scan_id, finding, result) VALUES (%s, %s, %s)",
                (scan, fid, result))
    con.commit()
    con.close()
    print(f"AFTER: {fid} is {'OPEN' if still_open else 'CLOSED'}")
    print("Result:", result)


if __name__ == "__main__":
    main()
