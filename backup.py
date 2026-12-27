"""Back up the real database, then prove the copy works in a separate database."""
import os
import shutil
import subprocess
import sys
from datetime import datetime

from db import TABLES, connect, url


def tool(name):
    return shutil.which(name) or sys.exit(f"{name} not found. Install postgresql-client")


def counts(con):
    return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}


def main():
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
    os.makedirs(folder, exist_ok=True)
    now = datetime.now()
    path = os.path.join(folder, f"apaar-{now:%Y%m%d-%H%M%S}.dump")
    with connect() as con:
        original = counts(con)
    subprocess.run([tool("pg_dump"), "-Fc", "--no-owner", "-f", path, "-d", url("real")],
                   check=True)

    # Restore into a third database. The real one is never touched.
    with connect("restore") as con:
        con.execute("DROP SCHEMA public CASCADE")
        con.execute("CREATE SCHEMA public")
    subprocess.run([tool("pg_restore"), "--no-owner", "--no-privileges", "--exit-on-error",
                    "--schema=public", "-d", url("restore"), path], check=True)
    with connect("restore") as con:
        restored = counts(con)
    ok = original == restored
    line = (f"{now:%Y-%m-%d %H:%M:%S} {'PASSED' if ok else 'FAILED'} "
            f"{os.path.basename(path)} rows={sum(restored.values())} of {sum(original.values())}")
    with open(os.path.join(folder, "restore-log.txt"), "a") as f:
        f.write(line + "\n")
    print(line)
    if not ok:
        raise SystemExit(f"Rows differ. Original: {original}. Restored: {restored}")


if __name__ == "__main__":
    main()
