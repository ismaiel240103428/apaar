import sqlite3
import networkx as nx

TARGET, CRITICALITY = "db", 10

def find_paths(db, ignore=None):
    g = nx.MultiDiGraph()
    g.add_nodes_from(["attacker", TARGET])
    rows = db.execute("""SELECT r.src, r.dst, f.id, f.likelihood
                         FROM reach r JOIN findings f ON f.host = r.dst
                         WHERE f.status = 'open'""")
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

def show(db):
    paths = find_paths(db)
    print(f"Open attack paths: {len(paths)}")
    for score, path in paths:
        print(f"  {score}: {' -> '.join(path)}")

if __name__ == "__main__":
    show(sqlite3.connect("lab.db"))
