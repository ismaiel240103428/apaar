# Team instructions

Part 1 sets up the lab on your own laptop. Part 2 helps you study the project.

Use this only on your own machines. Never connect Metasploitable 2 to the
internet, to Wi-Fi, or to a real network.

## Part 1: Set up the lab

### What you need

- A Windows laptop with 16 GB of memory and about 60 GB of free space
- VMware Workstation
- A Kali Linux virtual machine from <https://www.kali.org/get-kali/>
- Metasploitable 2 from <https://docs.rapid7.com/metasploit/metasploitable-2/>

Less memory? Study with a teammate whose laptop can run the lab.

### Step 1: Connect the machines (once)

Turn both machines off. In VMware, open **Edit virtual machine settings**.

| Machine | Memory | Adapter 1 | Adapter 2 | Adapter 3 |
|---|---|---|---|---|
| Kali | 4096 MB | NAT | Host-only | LAN segment `internal` |
| Metasploitable 2 | 512 MB | Host-only | LAN segment `internal` | none |

Create the LAN segment once with **LAN Segments > Add**, and choose the same one
on both machines. The order of the adapters matters.

### Step 2: Prepare Kali (once)

```bash
sudo apt update
sudo apt install -y git docker.io docker-compose nmap python3-venv postgresql
git clone https://github.com/ismaiel240103428/apaar.git
cd apaar
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
bash setup_db.sh
./venv/bin/python -m pytest
```

You should see three `OK` lines and `22 passed`.

Check the names of the adapters with `ip -br link`. You need `eth0`, `eth1` and
`eth2`. Give `eth0` its own profile so that Kali keeps its internet connection:

```bash
sudo nmcli connection add type ethernet ifname eth0 con-name internet
sudo nmcli connection up internet
```

### Step 3: Start the lab (every time)

1. Turn on both machines with **Power on**. Do not restore a snapshot.
2. In Metasploitable, log in with `msfadmin` / `msfadmin` (its public default).
   Type these one at a time:

   ```bash
   sudo ifconfig eth0 10.10.10.20 netmask 255.255.255.0
   sudo ifconfig eth1 10.10.20.20 netmask 255.255.255.0 up
   ```

3. In Kali:

   ```bash
   cd ~/apaar
   bash start.sh
   ```

   You should see five `OK` lines.
4. Open <http://localhost:8501> in Kali.

### Step 4: Try the full cycle

1. **Attack paths:** press **Scan now** and wait a few minutes. We got 14 paths.
2. Choose `app:8080`, then **Approve and fix**. We got 0 paths.
3. **Scenario:** play one path on the scan before the fix, then on the scan after.
4. **Report:** compare the two scans.
5. **Data:** look at the scan history and the SQL tables.

Your numbers can differ a little, because the CVE data online changes. Run
`bash start.sh` again to return to the start. To finish, press Ctrl+C and run
`sudo poweroff`.

### If something goes wrong

| Problem | Try this |
|---|---|
| A line says `WRONG` | Repeat the two Metasploitable commands, then run `bash start.sh` again |
| Kali has no internet | Start **VMware NAT Service** in Windows (`services.msc`) |
| No CVEs in the scan | Check the internet connection. vulners works online |
| `No .env file` | Run `bash setup_db.sh` |
| `collation version mismatch` | Run `REINDEX` and `ALTER DATABASE ... REFRESH COLLATION VERSION` for `template1` and `postgres`, as PostgreSQL suggests |
| No **Approve** button | Only `app:8080` and `db:8080` have an automatic fix |

## Part 2: Study guide

### The project in one minute

A scanner lists weaknesses, but not how they connect. APAAR scans a lab, draws
the possible routes to the database, finds the fix that closes the most routes,
waits for approval, applies it, and scans again to check.

```
attacker -> Metasploitable 2 -> app -> db
```

### Who should know which file

| Role | Files | Be ready to explain |
|---|---|---|
| Database & Integration | `db.py`, `backup.py`, `tests/`, `start.sh` | How each scan is stored, and why there are three databases |
| Dashboard & Visualization | `app.py`, `dashboard.py`, `pages/`, `report.py` | What each page reads and shows |
| Remediation & Verification | `real_fix.py`, `health.py` | Approval, the allowed list, and how a fix is checked |
| Attack Graph & Risk Scoring | `graph.py`, `scan.py`, `scenario.py` | How a path is built, the score, and the best fix |

Everyone should also know the lab, the result, and the limits.

### The score

- **Step likelihood** = severity / 10 x exploitability x confidence
- **Path score** = all steps multiplied x 10

Example for FTP: first step `10/10 x 1.0 x 0.9 = 0.9`. The app and db steps are
`5/10 x 0.6 x 0.9 = 0.27` each. So `0.9 x 0.27 x 0.27 x 10 = 0.66`.

### Words to know

| Word | Meaning |
|---|---|
| CVE | The ID of one known vulnerability |
| CVSS | A severity score from 0 to 10 |
| Choke point | A step that every path needs |
| Residual risk | What is still weak after the fix |
| Precision | Of what we reported, how much was correct |
| Recall | Of what is really there, how much we found |

### Questions to practice

Answer out loud before you open the answer.

<details><summary>Where does the data come from?</summary>
From our own scan. Nmap finds services and versions, vulners matches CVEs, and
PostgreSQL stores the result.</details>

<details><summary>Are all 555 CVEs real?</summary>
The CVEs are real, but they are matched by version. Some may not apply, and we did
not confirm them one by one.</details>

<details><summary>Why did one fix close 14 paths?</summary>
Every path needs the service on the app server. Without it, the attacker cannot
move from Metasploitable 2 to the app server.</details>

<details><summary>Is the network safe now?</summary>
No. The path to the database is closed, but 15 findings are still open.</details>

<details><summary>Did you attack the machine?</summary>
No. The paths are possible routes. In a scenario, observed events come from the
scan, and simulated events are our model.</details>

<details><summary>Are the app and db weaknesses real?</summary>
They run a harmless test service that our policy does not allow. The known
weaknesses are on Metasploitable 2.</details>

<details><summary>Why is Samba ranked lower than FTP?</summary>
Both have a severity of 10, but Nmap found only a range of versions for Samba. The
confidence is 0.5, not 0.9.</details>

<details><summary>Who chose the weights?</summary>
We did. They are not a published standard, and we say so in the documents.</details>

<details><summary>Why is it not fully automatic?</summary>
A fix can stop a service that people need. A person must approve it, and only fixes
on the allowed list can run.</details>

<details><summary>Why PostgreSQL and not SQLite?</summary>
SQLite would be enough for this lab. PostgreSQL is in our requirements. It has users
and passwords, and it suits a system that grows.</details>

<details><summary>Why is accuracy not 100%?</summary>
Nmap checks the 1,000 most common ports, so it missed three services. Some insecure
services, such as NFS and VNC, had no matching CVE.</details>

### Try a change yourself

1. In `scan.py`, find `RULES` and add this line:
   `"vnc": (7.5, "Remote screen access"),`
2. Scan again. VNC should become a finding, with one more path.
3. Explain why the number changed. Then undo it with `git checkout scan.py`.

If you can do this and explain it, you understand how the scan and the graph work.
