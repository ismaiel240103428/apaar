"""Compare services in two scans: what a fix closed, kept or broke."""


def service_health(con, before, after):
    """Return {'closed by a fix': [...], 'still working': [...], 'lost': [...]}."""
    def services(scan):
        return {f"{h}:{p}" for h, p in con.execute(
            "SELECT host, port FROM services WHERE scan_id = %s", (scan,))}

    fixed = {r[0] for r in con.execute(
        """SELECT finding FROM fixes WHERE result = 'verified'
           AND scan_id >= %s AND scan_id < %s""", (before, after))}
    old, new = services(before), services(after)
    return {"closed by a fix": sorted((old - new) & fixed),
            "still working": sorted(old & new),
            "lost": sorted(old - new - fixed)}


def impact(con, scan, finding):
    """Say what stops, and what else runs on the same machine."""
    host, port = finding.split(":")
    rows = con.execute("SELECT port, name FROM services WHERE scan_id = %s AND host = %s",
                       (scan, host)).fetchall()
    name = next((n for p, n in rows if p == int(port)), "service")
    others = len(rows) - 1
    rest = "No other open service runs" if others == 0 else f"{others} other open services run"
    return f"Stops {name} on port {port}. {rest} on {host}."
