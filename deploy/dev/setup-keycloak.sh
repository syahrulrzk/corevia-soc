#!/usr/bin/env bash
# Realm, client, dan user "administrator" (Platform Admin). Aman dijalankan ulang. HANYA DEV.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
umask 077
add_env() { [[ -n $(env_get "$1") ]] || echo "$1=$(openssl rand -hex "$2")" >> "$dev_dir/.env"; }
add_env OIDC_CLIENT_SECRET 32
add_env ADMIN_INITIAL_PASSWORD 12
add_env KC_ADMIN_CLIENT_SECRET 32
[[ -n $(env_get ADMIN_EMAIL) ]] || echo "ADMIN_EMAIL=administrator@corevia.local" >> "$dev_dir/.env"
admin_email=$(env_get ADMIN_EMAIL | tr '[:upper:]' '[:lower:]')
[[ $admin_email =~ ^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]+$ ]] || { echo "ADMIN_EMAIL tidak valid" >&2; exit 1; }

kc() { docker exec -i corevia-soc-dev-keycloak-1 /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }
echo "menunggu Keycloak..."
for _ in $(seq 60); do curl -fs http://127.0.0.1:18080/realms/master >/dev/null && break; sleep 2; done
env_get KEYCLOAK_ADMIN_PASSWORD | docker exec -i corevia-soc-dev-keycloak-1 sh -c \
  'read -r p; /opt/keycloak/bin/kcadm.sh config credentials --config /tmp/kcadm.config --server http://localhost:8080 --realm master --user admin --password "$p"' >/dev/null

kc get realms/corevia >/dev/null 2>&1 || kc create realms -s realm=corevia -s enabled=true
kc update realms/corevia -f - <<JSON
{ "displayName": "COREVIA SOC", "loginTheme": "corevia", "internationalizationEnabled": true, "supportedLocales": ["en","id"], "defaultLocale": "en", "registrationAllowed": false,
  "bruteForceProtected": true, "failureFactor": 5,
  "registrationEmailAsUsername": true, "loginWithEmailAllowed": true, "duplicateEmailsAllowed": false, "editUsernameAllowed": true,
  "passwordPolicy": "hashAlgorithm(argon2) and length(12) and notUsername and passwordHistory(3)",
  "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 28800,
  "eventsEnabled": true, "adminEventsEnabled": true }
JSON

cid=$(kc get clients -r corevia -q clientId=corevia-web --fields id --format csv --noquotes)
[[ -n $cid ]] || cid=$(kc create clients -r corevia -s clientId=corevia-web -i)
kc update "clients/$cid" -r corevia -f - <<JSON
{ "enabled": true, "publicClient": false, "secret": "$(env_get OIDC_CLIENT_SECRET)",
  "standardFlowEnabled": true, "implicitFlowEnabled": false, "directAccessGrantsEnabled": false,
  "redirectUris": ["http://127.0.0.1:13000/auth/callback"], "webOrigins": [],
  "attributes": { "pkce.code.challenge.method": "S256" } }
JSON

# Service account untuk core-api: membuat akun saat user diundang dari UI. Hanya role kelola user di realm ini.
aid=$(kc get clients -r corevia -q clientId=corevia-admin --fields id --format csv --noquotes)
[[ -n $aid ]] || aid=$(kc create clients -r corevia -s clientId=corevia-admin -i)
kc update "clients/$aid" -r corevia -f - <<JSON
{ "enabled": true, "publicClient": false, "secret": "$(env_get KC_ADMIN_CLIENT_SECRET)", "serviceAccountsEnabled": true,
  "standardFlowEnabled": false, "implicitFlowEnabled": false, "directAccessGrantsEnabled": false, "redirectUris": [], "webOrigins": [] }
JSON
kc add-roles -r corevia --uusername service-account-corevia-admin --cclientid realm-management \
  --rolename view-users --rolename query-users --rolename manage-users

find_user() { kc get users -r corevia -q "username=$1" -q exact=true --fields id --format csv --noquotes; }
uid=$(find_user "$admin_email")
[[ -n $uid ]] || uid=$(find_user administrator)   # nama lama, sebelum login pakai email
if [[ -z $uid ]]; then
  uid=$(kc create users -r corevia -s "username=$admin_email" -s "email=$admin_email" -s enabled=true -s emailVerified=true \
    -s firstName=Platform -s lastName=Administrator -i)
  printf '{"type":"password","temporary":true,"value":"%s"}' "$(env_get ADMIN_INITIAL_PASSWORD)" |
    kc update "users/$uid/reset-password" -r corevia -f -
  # Wajib ganti password saat login pertama. MFA belum diwajibkan (dev); wajib sebelum production.
  kc update "users/$uid" -r corevia -s 'requiredActions=["UPDATE_PASSWORD"]'
fi
[[ $uid =~ ^[0-9a-f-]{36}$ ]] || { echo "ID user tidak valid" >&2; exit 1; }
# Email adalah username. Password dan MFA yang sudah ada tidak berubah.
kc update "users/$uid" -r corevia -s "username=$admin_email" -s "email=$admin_email"
psql_as OWNER -c "INSERT INTO users (oidc_subject, username, is_platform_admin) VALUES ('$uid','$admin_email',true)
  ON CONFLICT (oidc_subject) DO UPDATE SET username = excluded.username, is_platform_admin = true"

web_env="$root_dir/apps/web/.env.local"
public=$(env_get PUBLIC_HOST)
if [[ -n $public ]]; then app_url="https://$public:13443"; issuer="https://$public:18443/realms/corevia"
else app_url="http://127.0.0.1:13000"; issuer="http://127.0.0.1:18080/realms/corevia"; fi
kc update "clients/$cid" -r corevia -s "redirectUris=[\"$app_url/auth/callback\"]"
cat > "$web_env" <<ENV
APP_URL=$app_url
OIDC_ISSUER=$issuer
OIDC_CLIENT_ID=corevia-web
OIDC_CLIENT_SECRET=$(env_get OIDC_CLIENT_SECRET)
DATABASE_URL=postgresql://$(env_get DB_APP_USER):$(env_get DB_APP_PASSWORD)@$(env_get DB_HOST):$(env_get DB_PORT)/$(env_get DB_NAME)
REDIS_URL=redis://:$(env_get REDIS_PASSWORD)@127.0.0.1:16379
ENV
chmod 600 "$web_env"
echo "OK: realm corevia, client corevia-web, login admin: $admin_email"
