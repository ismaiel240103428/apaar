#!/bin/bash
# Create the real, test and restore databases. Safe to run again: it deletes nothing.
set -e
cd "$(dirname "$0")"
sudo systemctl start postgresql

# The password is random and stays in .env, which Git ignores
if [ ! -f .env ]; then
  (umask 077; echo "APAAR_DB_PASSWORD=$(openssl rand -hex 24)" > .env)
fi
. ./.env

cd /tmp
sudo -u postgres psql -q -v ON_ERROR_STOP=1 << SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'apaar') THEN
    CREATE ROLE apaar LOGIN;
  END IF;
END \$\$;
ALTER ROLE apaar PASSWORD '$APAAR_DB_PASSWORD';
SQL
for name in attack_path_db attack_path_test_db attack_path_restore_db; do
  found=$(sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname = '$name'")
  [ "$found" = 1 ] || sudo -u postgres createdb -O apaar "$name"
  PGPASSWORD=$APAAR_DB_PASSWORD psql -h localhost -U apaar -d "$name" \
    -tAc "SELECT 'OK: ' || current_database()"
done
