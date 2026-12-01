#!/usr/bin/env bash
# Buat database dan user COREVIA di PostgreSQL host. Aman dijalankan ulang.
# Pakai: ./deploy/dev/init-db.sh   (akan minta password sudo)
set -euo pipefail
env_file="$(dirname "$(readlink -f "$0")")/.env"
get() {
  local v
  v=$(sed -n "s/^$1=//p" "$env_file")
  [[ $v =~ ^[A-Za-z0-9_]+$ ]] || { echo "Nilai $1 di .env kosong atau tidak valid" >&2; exit 1; }
  printf '%s' "$v"
}
db=$(get DB_NAME)
owner=$(get DB_OWNER_USER); owner_pw=$(get DB_OWNER_PASSWORD)
app=$(get DB_APP_USER);     app_pw=$(get DB_APP_PASSWORD)
port=$(get DB_PORT)
sudo -v
# SQL lewat stdin supaya password tidak muncul di daftar proses.
sudo -u postgres psql -p "$port" -d postgres -v ON_ERROR_STOP=1 -q <<SQL
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SELECT 'CREATE ROLE $owner' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$owner') \gexec
SELECT 'CREATE ROLE $app'   WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$app') \gexec
ALTER ROLE $owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$owner_pw';
ALTER ROLE $app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$app_pw';
SELECT 'CREATE DATABASE $db OWNER $owner' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$db') \gexec
REVOKE ALL ON DATABASE $db FROM PUBLIC;
GRANT CONNECT ON DATABASE $db TO $app;
\connect $db
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO $owner;
GRANT USAGE ON SCHEMA public TO $app;
ALTER DEFAULT PRIVILEGES FOR ROLE $owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO $app;
ALTER DEFAULT PRIVILEGES FOR ROLE $owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO $app;
SQL
echo "OK: database $db, user $owner (migrasi) dan $app (aplikasi)."
