-- Platform Admin boleh membaca semua user, membership, dan audit.
-- SECURITY DEFINER menghindari rekursi RLS pada tabel users.
CREATE FUNCTION app_is_platform_admin() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
$$ SELECT coalesce((SELECT is_platform_admin FROM users WHERE id = app_user_id()), false) $$;
REVOKE ALL ON FUNCTION app_is_platform_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_is_platform_admin() TO corevia_app;
CREATE POLICY admin_read ON users       FOR SELECT TO corevia_app USING (app_is_platform_admin());
CREATE POLICY admin_read ON memberships FOR SELECT TO corevia_app USING (app_is_platform_admin());
CREATE POLICY admin_read ON audit_log   FOR SELECT TO corevia_app USING (app_is_platform_admin());
