-- Membuat tenant dan integrasi Wazuh dari aplikasi. Role aplikasi tetap tanpa INSERT langsung;
-- semua lewat fungsi yang memeriksa izin dan menulis audit.

CREATE FUNCTION app_create_tenant(p_slug text, p_name text, p_retention integer) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE new_id uuid;
BEGIN
  IF app_user_id() IS NULL OR NOT app_is_platform_admin() THEN
    RAISE EXCEPTION 'hanya Platform Admin yang boleh membuat tenant' USING ERRCODE = '42501';
  END IF;
  IF char_length(btrim(p_name)) NOT BETWEEN 2 AND 100 THEN
    RAISE EXCEPTION 'nama tenant 2-100 karakter' USING ERRCODE = '23514';
  END IF;
  INSERT INTO tenants (slug, name, retention_days) VALUES (p_slug, btrim(p_name), p_retention) RETURNING id INTO new_id;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (new_id, app_user_id(), 'tenant.create', jsonb_build_object('slug', p_slug, 'name', btrim(p_name), 'retention_days', p_retention));
  RETURN new_id;
END $$;

-- Integrasi Wazuh (pull). Kredensial sudah dienkripsi oleh core-api (terikat ke p_id).
CREATE FUNCTION app_create_wazuh_integration(
  p_id uuid, p_name text, p_url text, p_username text, p_password_enc bytea, p_index_pattern text,
  p_ca_pem text, p_insecure boolean, p_interval integer, p_mapping text, p_agent_group text, p_agent_ids text[],
  p_api_url text, p_api_username text, p_api_password_enc bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id();
BEGIN
  IF t IS NULL OR app_user_id() IS NULL OR NOT (app_is_platform_admin() OR EXISTS (
       SELECT 1 FROM memberships WHERE tenant_id = t AND user_id = app_user_id() AND role IN ('tenant_admin', 'security_engineer'))) THEN
    RAISE EXCEPTION 'tidak berhak menambah integrasi' USING ERRCODE = '42501';
  END IF;
  IF char_length(btrim(p_name)) NOT BETWEEN 2 AND 100 THEN
    RAISE EXCEPTION 'nama integrasi 2-100 karakter' USING ERRCODE = '23514';
  END IF;
  INSERT INTO integrations (id, tenant_id, name, source_type, key_hash) VALUES (p_id, t, btrim(p_name), 'wazuh', NULL);
  INSERT INTO wazuh_pull_sources (integration_id, tenant_id, url, username, password_enc, index_pattern, ca_pem, insecure_tls,
    interval_seconds, mapping, agent_group, agent_ids, api_url, api_username, api_password_enc, test_requested_at)
  VALUES (p_id, t, p_url, p_username, p_password_enc, p_index_pattern, nullif(p_ca_pem, ''), p_insecure,
    p_interval, p_mapping, nullif(p_agent_group, ''), coalesce(p_agent_ids, '{}'), nullif(p_api_url, ''), nullif(p_api_username, ''), p_api_password_enc, now());  -- langsung diuji worker
  -- Detail audit tanpa kredensial.
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'integration.create', jsonb_build_object('integration_id', p_id, 'name', btrim(p_name), 'type', 'wazuh_pull',
      'url', p_url, 'mapping', p_mapping, 'agent_group', p_agent_group, 'api', p_api_url IS NOT NULL));
END $$;

REVOKE ALL ON FUNCTION app_create_tenant(text, text, integer),
  app_create_wazuh_integration(uuid, text, text, text, bytea, text, text, boolean, integer, text, text, text[], text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_create_tenant(text, text, integer),
  app_create_wazuh_integration(uuid, text, text, text, bytea, text, text, boolean, integer, text, text, text[], text, text, bytea) TO corevia_app;
