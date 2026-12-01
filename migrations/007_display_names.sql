-- Nama tampilan user untuk konteks tenant aktif (assignee, pembuat, penulis catatan, riwayat).
-- RLS users menyembunyikan Platform Admin dari anggota tenant, padahal admin boleh jadi assignee.
-- Fungsi ini hanya mengembalikan username (bukan oidc_subject atau kolom lain), dan hanya untuk
-- Platform Admin atau anggota tenant aktif.
CREATE FUNCTION app_display_name(p_user uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.username FROM users u
   WHERE u.id = p_user AND app_current_tenant() IS NOT NULL
     AND (u.is_platform_admin OR EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.tenant_id = app_current_tenant()))
$$;

-- Calon assignee tenant aktif: anggota non-viewer dan Platform Admin (sama dengan incidents_guard).
CREATE FUNCTION app_assignable_users() RETURNS TABLE (id uuid, username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.id, u.username FROM users u
   WHERE app_current_tenant() IS NOT NULL
     AND (u.is_platform_admin OR EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.tenant_id = app_current_tenant() AND m.role <> 'viewer'))
   ORDER BY u.username
$$;

REVOKE ALL ON FUNCTION app_display_name(uuid), app_assignable_users() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_display_name(uuid), app_assignable_users() TO corevia_app;
