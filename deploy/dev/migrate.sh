#!/usr/bin/env bash
# Terapkan migrations/*.sql yang belum diterapkan.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
psql_as OWNER -c "SET client_min_messages = warning;
  CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
  REVOKE ALL ON schema_migrations FROM $(env_get DB_APP_USER);"
for f in "$root_dir"/migrations/*.sql; do
  name=$(basename "$f")
  [[ $name =~ ^[0-9a-z_]+\.sql$ ]] || { echo "Nama migrasi tidak valid: $name" >&2; exit 1; }
  if [[ -z $(psql_as OWNER -At -c "SELECT 1 FROM schema_migrations WHERE name = '$name'") ]]; then
    psql_as OWNER --single-transaction -f "$f" -c "INSERT INTO schema_migrations (name) VALUES ('$name')"
    echo "diterapkan: $name"
  fi
done
