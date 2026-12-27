#!/bin/bash
# Start the lab at its baseline, check it, and open the dashboard
cd "$(dirname "$0")" || exit 1
[ -f .env ] || bash setup_db.sh || exit 1
sudo systemctl start docker postgresql
sudo docker-compose -p lab up -d || exit 1
sudo bash join.sh > /dev/null
sudo docker-compose -p lab restart > /dev/null 2>&1
for h in app db; do
  sudo docker exec -d "$h" nc -lk -p 8080 -e echo "test service"
done

check() {  # from, address, name, expected
  if sudo docker exec "$1" ping -c1 -W2 "$2" > /dev/null 2>&1; then r=yes; else r=no; fi
  if [ "$r" = "$4" ]; then echo "OK     $1 reaches $3: $r"; else echo "WRONG  $1 reaches $3: $r"; bad=1; fi
}
check attacker 10.10.10.20 Metasploitable yes
check attacker 10.10.20.30 app no
check attacker 10.10.30.40 db no
check app 10.10.20.20 Metasploitable yes
check app 10.10.30.40 db yes
if [ -n "$bad" ]; then
  echo "The lab is not ready. In Metasploitable, one line at a time:"
  echo "  sudo ifconfig eth0 10.10.10.20 netmask 255.255.255.0"
  echo "  sudo ifconfig eth1 10.10.20.20 netmask 255.255.255.0 up"
  exit 1
fi
echo "Lab ready. Open http://localhost:8501 and press Scan now."
exec sudo ./venv/bin/streamlit run app.py
