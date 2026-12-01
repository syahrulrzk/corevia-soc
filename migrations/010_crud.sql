-- CRUD tenant dan integrasi dari aplikasi.
-- Tenant tidak dihapus fisik: audit_log (append-only) tetap merujuknya. "Hapus" = disembunyikan dari
-- semua akses, integrasi dihapus, dan event di OpenSearch dibersihkan oleh worker.

ALTER TABLE tenants ADD COLUMN deleted_at timestamptz;

DROP POLICY allowed ON tenants;
CREATE POLICY allowed ON tenants FOR SELECT TO corevia_app USING (
  deleted_at IS NULL AND (
    EXISTS (SELECT 1 FROM users u WHERE u.id = app_user_id() AND u.is_platform_admin)
    OR EXISTS (SELECT 1 FROM memberships m WHERE m.tenant_id = tenants.id AND m.user_id = app_user_id())));

-- Tenant terhapus tidak pernah menjadi tenant aktif (dipakai RLS insiden, anggota, dll.).
CREATE OR REPLACE FUNCTION app_current_tenant() RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT x.t FROM (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid AS t) x
   WHERE x.t IS NOT NULL
     AND EXISTS (SELECT 1 FROM tenants WHERE id = x.t AND deleted_at IS NULL)
     AND (app_is_platform_admin() OR EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = app_user_id() AND m.tenant_id = x.t))
$$;

CREATE OR REPLACE FUNCTION app_retention_targets() RETURNS TABLE (tenant_id uuid, retention_days integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
$$ SELECT id, retention_days FROM tenants WHERE deleted_at IS NULL ORDER BY id $$;

-- Untuk worker: tenant terhapus yang event-nya harus dibersihkan.
CREATE FUNCTION app_deleted_tenants() RETURNS TABLE (tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
$$ SELECT id FROM tenants WHERE deleted_at IS NOT NULL ORDER BY id $$;

CREATE FUNCTION app_can_manage_tenant(p_tenant uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT app_user_id() IS NOT NULL AND (app_is_platform_admin() OR EXISTS (
    SELECT 1 FROM memberships WHERE tenant_id = p_tenant AND user_id = app_user_id() AND role = 'tenant_admin'))
$$;

-- Izin integrasi: sama dengan membuat (Platform Admin, Tenant Admin, Security Engineer).
CREATE FUNCTION app_can_manage_integrations(p_tenant uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT app_user_id() IS NOT NULL AND (app_is_platform_admin() OR EXISTS (
    SELECT 1 FROM memberships WHERE tenant_id = p_tenant AND user_id = app_user_id() AND role IN ('tenant_admin', 'security_engineer')))
$$;

CREATE FUNCTION app_update_tenant(p_tenant uuid, p_name text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE old_name text;
BEGIN
  IF p_tenant IS DISTINCT FROM app_tenant_id() OR NOT app_can_manage_tenant(p_tenant) THEN
    RAISE EXCEPTION 'tidak berhak mengubah tenant' USING ERRCODE = '42501';
  END IF;
  IF char_length(btrim(p_name)) NOT BETWEEN 2 AND 100 THEN
    RAISE EXCEPTION 'nama tenant 2-100 karakter' USING ERRCODE = '23514';
  END IF;
  SELECT name INTO old_name FROM tenants WHERE id = p_tenant FOR UPDATE;
  IF old_name IS DISTINCT FROM btrim(p_name) THEN
    UPDATE tenants SET name = btrim(p_name) WHERE id = p_tenant;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (p_tenant, app_user_id(), 'tenant.update', jsonb_build_object('changes', jsonb_build_object('name', jsonb_build_array(old_name, btrim(p_name)))));
  END IF;
END $$;

-- Hapus tenant: hanya Platform Admin, wajib menyebut slug tenant (konfirmasi, design.md §6).
CREATE FUNCTION app_delete_tenant(p_tenant uuid, p_confirm_slug text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE s text; n text;
BEGIN
  IF app_user_id() IS NULL OR NOT app_is_platform_admin() OR p_tenant IS DISTINCT FROM app_tenant_id() THEN
    RAISE EXCEPTION 'hanya Platform Admin yang boleh menghapus tenant' USING ERRCODE = '42501';
  END IF;
  SELECT slug, name INTO s, n FROM tenants WHERE id = p_tenant AND deleted_at IS NULL FOR UPDATE;
  IF s IS NULL OR p_confirm_slug IS DISTINCT FROM s THEN
    RAISE EXCEPTION 'konfirmasi slug tidak cocok' USING ERRCODE = '22023';
  END IF;
  DELETE FROM integrations WHERE tenant_id = p_tenant;           -- sumber pull dan agent ikut terhapus
  UPDATE tenants SET deleted_at = now() WHERE id = p_tenant;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (p_tenant, app_user_id(), 'tenant.delete', jsonb_build_object('slug', s, 'name', n));
END $$;

-- ---------- Integrasi ----------

CREATE FUNCTION app_delete_integration(p_id uuid, p_confirm_name text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id(); n text; typ text;
BEGIN
  IF t IS NULL OR NOT app_can_manage_integrations(t) THEN
    RAISE EXCEPTION 'tidak berhak menghapus integrasi' USING ERRCODE = '42501';
  END IF;
  SELECT name, source_type INTO n, typ FROM integrations WHERE id = p_id AND tenant_id = t FOR UPDATE;
  IF n IS NULL THEN
    RAISE EXCEPTION 'integrasi tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  IF p_confirm_name IS DISTINCT FROM n THEN
    RAISE EXCEPTION 'konfirmasi nama tidak cocok' USING ERRCODE = '22023';
  END IF;
  DELETE FROM integrations WHERE id = p_id;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'integration.delete', jsonb_build_object('integration_id', p_id, 'name', n, 'type', typ));
END $$;

CREATE FUNCTION app_set_integration_enabled(p_id uuid, p_enabled boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id(); was boolean;
BEGIN
  IF t IS NULL OR NOT app_can_manage_integrations(t) THEN
    RAISE EXCEPTION 'tidak berhak mengubah integrasi' USING ERRCODE = '42501';
  END IF;
  SELECT enabled INTO was FROM integrations WHERE id = p_id AND tenant_id = t FOR UPDATE;
  IF was IS NULL THEN
    RAISE EXCEPTION 'integrasi tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  IF was IS DISTINCT FROM p_enabled THEN
    UPDATE integrations SET enabled = p_enabled WHERE id = p_id;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), CASE WHEN p_enabled THEN 'integration.enable' ELSE 'integration.disable' END, jsonb_build_object('integration_id', p_id));
  END IF;
END $$;

-- Konfigurasi untuk form ubah: tanpa password dan isi CA, hanya penanda ada/tidaknya.
CREATE FUNCTION app_wazuh_config(p_id uuid) RETURNS TABLE (
  name text, enabled boolean, url text, username text, index_pattern text, has_ca boolean, insecure_tls boolean, interval_seconds integer,
  mapping text, agent_group text, agent_ids text[], api_url text, api_username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT i.name, i.enabled, s.url, s.username, s.index_pattern, s.ca_pem IS NOT NULL, s.insecure_tls, s.interval_seconds,
         s.mapping, s.agent_group, CASE WHEN s.mapping = 'ids' THEN s.agent_ids ELSE '{}' END, s.api_url, s.api_username
    FROM wazuh_pull_sources s JOIN integrations i ON i.id = s.integration_id
   WHERE s.integration_id = p_id AND s.tenant_id = app_tenant_id()
$$;

-- Ubah integrasi Wazuh. NULL pada password = tetap. p_ca: NULL = tetap, '' = hapus.
-- p_api: 'keep' | 'set' | 'remove'. Ganti indexer/pola index mengulang checkpoint dari awal.
CREATE FUNCTION app_update_wazuh_integration(
  p_id uuid, p_name text, p_url text, p_username text, p_password_enc bytea, p_index_pattern text,
  p_ca_pem text, p_insecure boolean, p_interval integer, p_mapping text, p_agent_group text, p_agent_ids text[],
  p_api text, p_api_url text, p_api_username text, p_api_password_enc bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id(); old wazuh_pull_sources; old_name text; changed text[] := '{}';
BEGIN
  IF t IS NULL OR NOT app_can_manage_integrations(t) THEN
    RAISE EXCEPTION 'tidak berhak mengubah integrasi' USING ERRCODE = '42501';
  END IF;
  SELECT s.* INTO old FROM wazuh_pull_sources s WHERE s.integration_id = p_id AND s.tenant_id = t FOR UPDATE;
  IF old.integration_id IS NULL THEN
    RAISE EXCEPTION 'integrasi tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  IF char_length(btrim(p_name)) NOT BETWEEN 2 AND 100 THEN
    RAISE EXCEPTION 'nama integrasi 2-100 karakter' USING ERRCODE = '23514';
  END IF;
  IF p_api = 'set' AND p_api_password_enc IS NULL AND old.api_password_enc IS NULL THEN
    RAISE EXCEPTION 'password Wazuh API wajib diisi' USING ERRCODE = '23514';
  END IF;
  SELECT name INTO old_name FROM integrations WHERE id = p_id;
  IF old_name IS DISTINCT FROM btrim(p_name) THEN changed := changed || 'name'; END IF;
  IF old.url IS DISTINCT FROM p_url THEN changed := changed || 'url'; END IF;
  IF old.username IS DISTINCT FROM p_username THEN changed := changed || 'username'; END IF;
  IF p_password_enc IS NOT NULL THEN changed := changed || 'password'; END IF;
  IF old.index_pattern IS DISTINCT FROM p_index_pattern THEN changed := changed || 'index_pattern'; END IF;
  IF p_ca_pem IS NOT NULL THEN changed := changed || 'ca'; END IF;
  IF old.insecure_tls IS DISTINCT FROM p_insecure THEN changed := changed || 'insecure_tls'; END IF;
  IF old.interval_seconds IS DISTINCT FROM p_interval THEN changed := changed || 'interval'; END IF;
  IF old.mapping IS DISTINCT FROM p_mapping OR old.agent_group IS DISTINCT FROM nullif(p_agent_group, '')
     OR (p_mapping = 'ids' AND old.agent_ids IS DISTINCT FROM p_agent_ids) THEN changed := changed || 'mapping'; END IF;
  IF p_api <> 'keep' THEN changed := changed || ('api_' || p_api); END IF;

  UPDATE integrations SET name = btrim(p_name) WHERE id = p_id;
  UPDATE wazuh_pull_sources SET
    url = p_url, username = p_username, password_enc = coalesce(p_password_enc, password_enc),
    index_pattern = p_index_pattern,
    ca_pem = CASE WHEN p_ca_pem IS NULL THEN ca_pem ELSE nullif(p_ca_pem, '') END,
    insecure_tls = p_insecure, interval_seconds = p_interval,
    mapping = p_mapping, agent_group = nullif(p_agent_group, ''),
    agent_ids = CASE WHEN p_mapping = 'ids' THEN p_agent_ids
                     WHEN p_mapping = 'group' AND old.mapping = 'group' AND old.agent_group = p_agent_group THEN agent_ids
                     ELSE '{}' END,
    agent_ids_resolved_at = CASE WHEN p_mapping = 'group' AND old.agent_group IS NOT DISTINCT FROM p_agent_group THEN agent_ids_resolved_at END,
    api_url = CASE p_api WHEN 'keep' THEN api_url WHEN 'remove' THEN NULL ELSE p_api_url END,
    api_username = CASE p_api WHEN 'keep' THEN api_username WHEN 'remove' THEN NULL ELSE p_api_username END,
    api_password_enc = CASE p_api WHEN 'keep' THEN api_password_enc WHEN 'remove' THEN NULL ELSE coalesce(p_api_password_enc, api_password_enc) END,
    checkpoint = CASE WHEN old.url IS DISTINCT FROM p_url OR old.index_pattern IS DISTINCT FROM p_index_pattern THEN NULL ELSE checkpoint END,
    last_error = NULL, test_requested_at = now()
  WHERE integration_id = p_id;
  IF p_api = 'remove' OR p_mapping <> old.mapping THEN
    DELETE FROM wazuh_agents WHERE integration_id = p_id;
  END IF;
  IF cardinality(changed) > 0 THEN
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), 'integration.update', jsonb_build_object('integration_id', p_id, 'fields', to_jsonb(changed)));
  END IF;
END $$;

REVOKE ALL ON FUNCTION app_deleted_tenants(), app_can_manage_tenant(uuid), app_can_manage_integrations(uuid),
  app_update_tenant(uuid, text), app_delete_tenant(uuid, text), app_delete_integration(uuid, text),
  app_set_integration_enabled(uuid, boolean), app_wazuh_config(uuid),
  app_update_wazuh_integration(uuid, text, text, text, bytea, text, text, boolean, integer, text, text, text[], text, text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_deleted_tenants(), app_can_manage_tenant(uuid), app_can_manage_integrations(uuid),
  app_update_tenant(uuid, text), app_delete_tenant(uuid, text), app_delete_integration(uuid, text),
  app_set_integration_enabled(uuid, boolean), app_wazuh_config(uuid),
  app_update_wazuh_integration(uuid, text, text, text, bytea, text, text, boolean, integer, text, text, text[], text, text, text, bytea) TO corevia_app;
