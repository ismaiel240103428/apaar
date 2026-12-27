<img src="docs/logo.jpg" width="260" alt="APAAR logo: attack paths stopped by a shield with a check mark">

# APAAR: Attack Path Analyzer and Auto-Remediation

APAAR scans a small lab network, shows how an attacker could move from one
machine to the next until they reach the database, and finds the one fix that
breaks the most paths. After a person approves the fix, it applies it and scans
again to check the result.

![Dashboard after the fix: no open path reaches the database](docs/after-fix.png)

## Result in our lab

| | Before | After one fix |
|---|---|---|
| Attack paths to the database | 14 | 0 |
| Open rated findings | 16 | 15 |

The other 15 findings are still open. They are listed as residual risks.

## How it works

1. `scan.py` finds machines and services with Nmap, and matches CVEs with the
   `vulners` script.
2. `graph.py` builds the attack graph and ranks the paths.
3. `real_fix.py` applies an approved fix and checks the port again.
4. `report.py` measures accuracy and writes a before/after report.
5. `app.py` is the Streamlit dashboard for all of this.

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
sudo apt install -y docker.io docker-compose nmap python3-venv
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
sudo docker-compose up -d
sudo bash join.sh
for h in app db; do sudo docker exec -d $h nc -lk -p 8080 -e echo "test service"; done
sudo ./venv/bin/python scan.py
./venv/bin/python import_meta.py
cp lab.db lab-before.db
sudo ./venv/bin/streamlit run app.py
```

Open http://localhost:8501. The dashboard runs with root access because it
controls Docker, so it only listens on localhost.

Run the tests with `./venv/bin/python -m pytest`.

## Limits

- CVEs are matched by software version and are not confirmed.
- Paths are possible routes. No attack is carried out.
- `app` and `db` run harmless test services. The real CVEs are on Metasploitable.
- The only automatic fix is stopping a service in a container.
- Results are stored in SQLite. PostgreSQL is planned.

## Safety

Use this only on machines you own or are allowed to test. Never connect
Metasploitable to the internet or to a real network.
