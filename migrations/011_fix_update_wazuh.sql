-- Perbaikan 010: text[] || 'x' dibaca sebagai literal array; pakai array_append.
CREATE OR REPLACE FUNCTION app_update_wazuh_integration(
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
  IF old_name IS DISTINCT FROM btrim(p_name) THEN changed := array_append(changed, 'name'); END IF;
  IF old.url IS DISTINCT FROM p_url THEN changed := array_append(changed, 'url'); END IF;
  IF old.username IS DISTINCT FROM p_username THEN changed := array_append(changed, 'username'); END IF;
  IF p_password_enc IS NOT NULL THEN changed := array_append(changed, 'password'); END IF;
  IF old.index_pattern IS DISTINCT FROM p_index_pattern THEN changed := array_append(changed, 'index_pattern'); END IF;
  IF p_ca_pem IS NOT NULL THEN changed := array_append(changed, 'ca'); END IF;
  IF old.insecure_tls IS DISTINCT FROM p_insecure THEN changed := array_append(changed, 'insecure_tls'); END IF;
  IF old.interval_seconds IS DISTINCT FROM p_interval THEN changed := array_append(changed, 'interval'); END IF;
  IF old.mapping IS DISTINCT FROM p_mapping OR old.agent_group IS DISTINCT FROM nullif(p_agent_group, '')
     OR (p_mapping = 'ids' AND old.agent_ids IS DISTINCT FROM p_agent_ids) THEN changed := array_append(changed, 'mapping'); END IF;
  IF p_api <> 'keep' THEN changed := array_append(changed, 'api_' || p_api); END IF;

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
