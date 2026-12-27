"""Build the attack graph of one scan and rank the paths."""
import networkx as nx

TARGET, CRITICALITY = "db", 10


def find_paths(con, scan_id, ignore=None):
    g = nx.MultiDiGraph()
    g.add_nodes_from(["attacker", TARGET])
    rows = con.execute("""SELECT r.src, r.dst, f.id, f.likelihood
                          FROM reach r
                          JOIN findings f ON f.scan_id = r.scan_id AND f.host = r.dst
                          WHERE r.scan_id = %s ORDER BY f.id""", (scan_id,))
    for src, dst, fid, likelihood in rows:
        if fid != ignore:
            g.add_edge(src, dst, key=fid, likelihood=likelihood)
    results = []
    for path in nx.all_simple_edge_paths(g, "attacker", TARGET):
        score = CRITICALITY
        for u, v, fid in path:
            score *= g[u][v][fid]["likelihood"]
        results.append((round(score, 2), [fid for _, _, fid in path]))
    return sorted(results, reverse=True)


if __name__ == "__main__":
    from db import connect, latest_scan
    with connect() as con:
        scan = latest_scan(con)
        paths = find_paths(con, scan)
    print(f"Scan {scan}. Open attack paths: {len(paths)}")
    for score, path in paths:
        print(f"  {score}: {' -> '.join(path)}")
