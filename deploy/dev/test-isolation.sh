#!/usr/bin/env bash
# Tes akses silang tenant. Gagal (exit 1) jika ada yang bocor.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
cleanup() {
  psql_as OWNER -c "DELETE FROM incidents WHERE tenant_id IN (SELECT id FROM tenants WHERE slug LIKE 'zz-test-%');
    DELETE FROM audit_log WHERE actor_user_id IN (SELECT id FROM users WHERE username LIKE 'zz-test-%')
      OR tenant_id IN (SELECT id FROM tenants WHERE slug LIKE 'zz-test-%');
    DELETE FROM users WHERE username LIKE 'zz-test-%';
    DELETE FROM tenants WHERE slug LIKE 'zz-test-%';"
}
trap cleanup EXIT
cleanup
psql_as OWNER <<'SQL'
INSERT INTO tenants (slug, name) VALUES ('zz-test-a','A'), ('zz-test-b','B');
INSERT INTO users (oidc_subject, username, is_platform_admin) VALUES
  ('zz-sub-a','zz-test-a',false), ('zz-sub-admin','zz-test-admin',true), ('zz-sub-v','zz-test-v',false),
  ('zz-sub-ta','zz-test-ta',false);
INSERT INTO memberships SELECT t.id, u.id, 'tenant_admin' FROM tenants t, users u WHERE t.slug='zz-test-a' AND u.username='zz-test-ta';
INSERT INTO memberships SELECT t.id, u.id, 'viewer' FROM tenants t, users u WHERE t.slug='zz-test-a' AND u.username='zz-test-v';
INSERT INTO incidents (tenant_id, title, severity, created_by)
  SELECT t.id, 'fixture '||t.slug, 'high', u.id FROM tenants t, users u WHERE t.slug LIKE 'zz-test-%' AND u.username='zz-test-admin';
INSERT INTO memberships SELECT t.id, u.id, 'soc_analyst' FROM tenants t, users u
  WHERE t.slug='zz-test-a' AND u.username='zz-test-a';
INSERT INTO integrations (tenant_id, name, source_type) SELECT id, 'zz-pull', 'wazuh' FROM tenants WHERE slug LIKE 'zz-test-%';
INSERT INTO wazuh_pull_sources (integration_id, tenant_id, url, username, password_enc)
  SELECT i.id, i.tenant_id, 'https://indexer.invalid:9200', 'reader', '\x00' FROM integrations i
    JOIN tenants t ON t.id = i.tenant_id WHERE t.slug LIKE 'zz-test-%' AND i.name = 'zz-pull';
INSERT INTO audit_log (tenant_id, actor_user_id, action)
  SELECT t.id, u.id, 'fixture' FROM tenants t, users u WHERE t.slug LIKE 'zz-test-%' AND u.username='zz-test-admin';
SQL
id() { psql_as OWNER -At -c "SELECT id FROM $1 WHERE $2 = '$3'"; }
ua=$(id users username zz-test-a); ad=$(id users username zz-test-admin)
uv=$(id users username zz-test-v); uta=$(id users username zz-test-ta)
ta=$(id tenants slug zz-test-a);   tb=$(id tenants slug zz-test-b)
fail=0
ctx() { printf "BEGIN; SELECT set_config('app.user_id','%s',true), set_config('app.tenant_id','%s',true) \\\\g /dev/null\n" "$1" "$2"; }
check() { # nama, user, tenant, sql, hasil yang diharapkan
  local got
  got=$( { ctx "$2" "$3"; echo "$4;"; echo "ROLLBACK;"; } | psql_as APP -At 2>&1 ) || true
  if [[ $got == *$5* ]]; then echo "ok    $1"; else echo "GAGAL $1 (dapat: $got)"; fail=1; fi
}
count_test="SELECT 'n=' || count(*) FROM tenants WHERE slug LIKE 'zz-test-%'"
audit="SELECT 'n=' || count(*) FROM audit_log WHERE action='fixture'"
check "tanpa konteks tidak melihat tenant"      "" ""    "$count_test" n=0
check "analyst A hanya melihat tenant A"        "$ua" "" "$count_test" n=1
check "platform admin melihat semua tenant"     "$ad" "" "$count_test" n=2
check "analyst A membaca audit tenant A"        "$ua" "$ta" "$audit" n=1
check "analyst A memaksa tenant B: kosong"      "$ua" "$tb" "$audit" n=0
check "admin membaca audit semua tenant"       "$ad" "$tb" "$audit" n=2
check "analyst A tidak melihat user lain"       "$ua" "" "SELECT 'n=' || count(*) FROM users WHERE username LIKE 'zz-test-%'" n=1
check "analyst A tidak bisa menulis ke tenant B" "$ua" "$tb" "INSERT INTO audit_log(tenant_id,actor_user_id,action) VALUES ('$tb','$ua','x')" "row-level security"
check "tidak bisa memalsukan pelaku audit"      "$ua" "$ta" "INSERT INTO audit_log(tenant_id,actor_user_id,action) VALUES ('$ta','$ad','x')" "row-level security"
check "admin melihat semua user"               "$ad" "" "SELECT 'n=' || count(*) FROM users WHERE username LIKE 'zz-test-%'" n=4
check "analyst A tidak membaca audit platform"  "$ua" "" "$audit" n=0
check "tidak bisa mengangkat diri jadi admin"   "$ua" "" "UPDATE users SET is_platform_admin=true" "permission denied"
check "audit tidak bisa dihapus"                "$ad" "$tb" "DELETE FROM audit_log" "permission denied"
check "audit tidak bisa diubah"                 "$ad" "$tb" "UPDATE audit_log SET action='x'" "permission denied"
inc="SELECT 'n=' || count(*) FROM incidents WHERE title LIKE 'fixture%'"
new_inc() { echo "INSERT INTO incidents(tenant_id,title,severity,created_by) VALUES ('$1','uji insiden','low','$2') RETURNING 'dibuat'"; }
check "analyst A melihat insiden tenant A saja"  "$ua" "$ta" "$inc" n=1
check "analyst A memaksa tenant B: insiden kosong" "$ua" "$tb" "$inc" n=0
check "analyst A membuat insiden di A"           "$ua" "$ta" "$(new_inc $ta $ua)" dibuat
check "analyst A tidak bisa membuat di B"        "$ua" "$tb" "$(new_inc $tb $ua)" "row-level security"
check "viewer tidak bisa membuat insiden"        "$uv" "$ta" "$(new_inc $ta $uv)" "row-level security"
check "tidak bisa memalsukan pembuat"            "$ua" "$ta" "$(new_inc $ta $ad)" "row-level security"
check "viewer tidak bisa mengubah insiden"       "$uv" "$ta" "WITH u AS (UPDATE incidents SET status='closed' RETURNING 1) SELECT 'n=' || count(*) FROM u" n=0
check "assign ke viewer ditolak"                 "$ua" "$ta" "UPDATE incidents SET assignee_id='$uv'" "bukan anggota"
check "assign ke platform admin boleh"           "$ua" "$ta" "UPDATE incidents SET assignee_id='$ad' RETURNING 'diubah'" diubah
check "tidak bisa memindah tenant insiden"       "$ua" "$ta" "UPDATE incidents SET tenant_id='$tb'" "permission denied"
check "insiden tidak bisa dihapus"               "$ad" "$ta" "DELETE FROM incidents" "permission denied"
set_ret() { echo "SELECT 'lama=' || app_set_retention('$1', $2)"; }
check "analyst tidak bisa mengubah retensi"      "$ua" "$ta" "$(set_ret $ta 7)" "tidak berhak"
check "viewer tidak bisa mengubah retensi"       "$uv" "$ta" "$(set_ret $ta 7)" "tidak berhak"
check "tanpa user tidak bisa mengubah retensi"   ""    ""    "$(set_ret $ta 7)" "tidak berhak"
check "tenant admin A mengubah retensi A"        "$uta" "$ta" "$(set_ret $ta 7)" lama=30
check "tenant admin A tidak bisa mengubah B"     "$uta" "$tb" "$(set_ret $tb 7)" "tidak berhak"
check "platform admin mengubah retensi B"        "$ad" "$tb" "$(set_ret $tb 90)" lama=30
check "nilai retensi di luar daftar ditolak"     "$ad" "$tb" "$(set_ret $tb 5)" "check constraint"
check "perubahan retensi tercatat di audit"      "$uta" "$ta" "$(set_ret $ta 60); SELECT 'n=' || count(*) FROM audit_log WHERE action='tenant.retention.update' AND tenant_id='$ta' AND detail->'changes'->'retention_days'->>1='60'" n=1
check "retensi tidak bisa diubah langsung"       "$ad" "$ta" "UPDATE tenants SET retention_days=7" "permission denied"
check "riwayat retensi tidak bisa dipalsukan"    "$ad" "$ta" "INSERT INTO retention_runs(tenant_id,retention_days,cutoff) VALUES ('$ta',30,now())" "permission denied"
pull="SELECT 'n=' || count(*) FROM wazuh_pull_sources WHERE url = 'https://indexer.invalid:9200'"
check "analyst A melihat status pull tenant A"   "$ua" "$ta" "$pull" n=1
check "analyst A memaksa tenant B: pull kosong"  "$ua" "$tb" "$pull" n=0
check "password pull tidak terbaca aplikasi"     "$ad" "$ta" "SELECT password_enc FROM wazuh_pull_sources" "permission denied"
check "CA pull tidak terbaca aplikasi"           "$ad" "$ta" "SELECT ca_pem FROM wazuh_pull_sources" "permission denied"
check "aplikasi tidak bisa mengubah sumber pull" "$ad" "$ta" "UPDATE wazuh_pull_sources SET url='https://evil.invalid'" "permission denied"
mismatch=$(psql_as OWNER -At -c "UPDATE wazuh_pull_sources SET tenant_id='$tb' WHERE tenant_id='$ta'" 2>&1 || true)
if [[ $mismatch == *"tidak cocok"* ]]; then echo "ok    tenant sumber pull wajib sama dengan integrasi"; else echo "GAGAL tenant sumber pull (dapat: $mismatch)"; fail=1; fi
check "nama admin terlihat di tenant aktif"      "$ua" "$ta" "SELECT 'nama=' || coalesce(app_display_name('$ad'), 'NULL')" nama=zz-test-admin
check "nama tidak terbaca tanpa akses tenant"    "$ua" "$tb" "SELECT 'nama=' || coalesce(app_display_name('$uv'), 'NULL')" nama=NULL
check "nama non-anggota tidak terbaca"           "$ad" "$tb" "SELECT 'nama=' || coalesce(app_display_name('$ua'), 'NULL')" nama=NULL
check "viewer bukan calon assignee"              "$ua" "$ta" "SELECT 'n=' || count(*) FROM app_assignable_users() WHERE id='$uv'" n=0
del_int() { echo "SELECT app_delete_integration((SELECT id FROM integrations WHERE tenant_id='$1' AND name='zz-pull'), '$2'); SELECT 'sisa=' || count(*) FROM integrations WHERE tenant_id='$1' AND name='zz-pull'"; }
check "analyst tidak bisa menghapus integrasi"   "$ua" "$ta" "$(del_int $ta zz-pull)" "tidak berhak"
check "hapus integrasi butuh nama yang cocok"    "$uta" "$ta" "$(del_int $ta salah)" "konfirmasi nama"
check "tenant admin A menghapus integrasi A"     "$uta" "$ta" "$(del_int $ta zz-pull)" "sisa=0"
check "integrasi B tidak terhapus lewat A"       "$ad" "$tb" "SELECT 'n=' || count(*) FROM integrations WHERE name='zz-pull'" n=1
check "tenant admin mengubah nama tenant A"      "$uta" "$ta" "SELECT app_update_tenant('$ta', 'A baru'); SELECT 'nama=' || name FROM tenants WHERE id='$ta'" "nama=A baru"
check "tenant admin A tidak bisa ubah tenant B"  "$uta" "$tb" "SELECT app_update_tenant('$tb', 'x y')" "tidak berhak"
check "tenant admin tidak bisa hapus tenant"     "$uta" "$ta" "SELECT app_delete_tenant('$ta', 'zz-test-a')" "hanya Platform Admin"
check "hapus tenant butuh slug yang cocok"       "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-a')" "konfirmasi slug"
check "admin menghapus tenant B"                 "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-b'); SELECT 'n=' || count(*) FROM tenants WHERE slug='zz-test-b'" n=0
check "tenant terhapus bukan tenant aktif"       "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-b'); SELECT 'aktif=' || coalesce(app_current_tenant()::text, 'NULL')" aktif=NULL
check "insiden tenant terhapus tidak terbaca"    "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-b'); SELECT 'n=' || count(*) FROM incidents WHERE tenant_id='$tb'" n=0
check "integrasi tenant terhapus ikut hilang"    "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-b'); SELECT 'n=' || count(*) FROM app_wazuh_sources() WHERE tenant_id='$tb'" n=0
check "audit penghapusan tetap ada"              "$ad" "$tb" "SELECT app_delete_tenant('$tb', 'zz-test-b'); SELECT 'n=' || count(*) FROM audit_log WHERE action='tenant.delete' AND detail->>'slug'='zz-test-b'" n=1
exit $fail
