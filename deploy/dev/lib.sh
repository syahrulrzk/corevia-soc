# Dipakai script dev: baca .env dan jalankan psql tanpa password di argumen.
dev_dir="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
root_dir="$(readlink -f "$dev_dir/../..")"
env_get() { sed -n "s/^$1=//p" "$dev_dir/.env"; }
psql_as() { # psql_as OWNER|APP [argumen psql]
  local role=$1; shift
  PGPASSWORD="$(env_get "DB_${role}_PASSWORD")" psql -X -q -v ON_ERROR_STOP=1 \
    -h "$(env_get DB_HOST)" -p "$(env_get DB_PORT)" -U "$(env_get "DB_${role}_USER")" -d "$(env_get DB_NAME)" "$@"
}
