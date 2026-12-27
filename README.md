<img src="docs/logo.jpg" width="260" alt="APAAR logo: attack paths stopped by a shield with a check mark">

# APAAR: Attack Path Analyzer and Auto-Remediation

APAAR scans a small lab network, shows how an attacker could move from one
machine to the next until they reach the database, and finds the one fix that
breaks the most paths. After a person approves the fix, it applies it and scans
again to check the result.

![Report page: 14 paths before the fix, 0 after, 24 services still working](docs/report.png)

## Result in our lab

| | Before | After one fix |
|---|---|---|
| Attack paths to the database | 14 | 0 |
| Open rated findings | 16 | 15 |

The other 24 services kept working. The other 15 findings are still open. They are listed as residual risks.

New to the project? Read [INSTRUCTIONS.md](INSTRUCTIONS.md) for the setup and a study guide.

## How it works

1. `scan.py` finds machines and services with Nmap, and matches CVEs with the
   `vulners` script.
2. `graph.py` builds the attack graph and ranks the paths.
3. `real_fix.py` applies an approved fix and checks the port again.
4. `report.py` measures accuracy and compares two saved scans.
5. `scenario.py` replays a path on a saved scan. Every event is marked as observed
   or simulated.
6. `health.py` shows which services a fix closed, kept or broke.
7. `app.py` is the Streamlit dashboard for all of this.

`db.py` stores everything in PostgreSQL. Every scan is kept, so nothing is
overwritten. Results go to `attack_path_db`, and tests use the separate
`attack_path_test_db`. `backup.py` saves a copy and proves it by restoring it into
`attack_path_restore_db`.

**Step likelihood** = severity / 10 x exploitability x confidence
**Path score** = all step likelihoods multiplied x criticality of the target (10)

Severity is the CVSS score. Services without a CVE get our own rating. The
exploitability and confidence weights are also our own choice.

## Lab

```
attacker -> Metasploitable 2 -> app -> db
```

`attacker`, `app` and `db` are Docker containers inside a Kali VM.
Metasploitable 2 is a separate VM. In VMware:

| VM | Adapter 1 | Adapter 2 | Adapter 3 |
|---|---|---|---|
| Kali | NAT | Host-only | LAN segment |
| Metasploitable 2 | Host-only | same LAN segment | |

## Run it

In Metasploitable (needed after every restart):

```bash
sudo ifconfig eth0 10.10.10.20 netmask 255.255.255.0
sudo ifconfig eth1 10.10.20.20 netmask 255.255.255.0 up
```

In Kali:

```bash
sudo apt install -y docker.io docker-compose nmap python3-venv postgresql
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
bash setup_db.sh
bash start.sh
```

Open http://localhost:8501 and press **Scan now**. The dashboard runs with root access because it
controls Docker, so it only listens on localhost.

`start.sh` starts the lab, checks every connection and opens the dashboard.

Tests: `./venv/bin/python -m pytest`. Backup: `./venv/bin/python backup.py`.

## Limits

- CVEs are matched by software version and are not confirmed.
- Paths are possible routes. No attack is carried out.
- `app` and `db` run harmless test services. The real CVEs are on Metasploitable.
- The only automatic fix is stopping a service in a container.
- Risk reduction counts paths to the database. Weaknesses on single machines can
  still be open.

## Safety

The database password is random and stays in `.env`, which is not in Git.

Use this only on machines you own or are allowed to test. Never connect
Metasploitable to the internet or to a real network.
