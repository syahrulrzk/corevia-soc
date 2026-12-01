-- Wazuh: tenant mapping, Wazuh API (agent), dan tes koneksi (PRD §5.9.1, §15.3).

-- Mapping: alert hanya ditarik untuk agent milik tenant ini.
--   all   : seluruh indexer milik satu tenant (Wazuh khusus tenant)
--   group : agent dalam grup Wazuh tertentu (id di-resolve lewat Wazuh API)
--   ids   : daftar id agent tetap
ALTER TABLE wazuh_pull_sources
  ADD COLUMN mapping text NOT NULL DEFAULT 'all' CHECK (mapping IN ('all', 'group', 'ids')),
  ADD COLUMN agent_group text CHECK (agent_group ~ '^[A-Za-z0-9._-]{1,128}$'),
  ADD COLUMN agent_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(agent_ids) <= 5000),
  ADD COLUMN agent_ids_resolved_at timestamptz,
  -- Wazuh API (manager). Opsional, wajib untuk mapping group.
  ADD COLUMN api_url text CHECK (api_url ~ '^https?://[^/?#@\s]+$'),
  ADD COLUMN api_username text CHECK (length(api_username) BETWEEN 1 AND 128),
  ADD COLUMN api_password_enc bytea,
  ADD COLUMN agents_synced_at timestamptz,
  ADD COLUMN agents_error text,
  -- Tes koneksi: diminta lewat aplikasi, dijalankan worker (yang memegang kunci kredensial).
  ADD COLUMN test_requested_at timestamptz,
  ADD COLUMN test_at timestamptz,
  ADD COLUMN test_result jsonb,
  ADD CONSTRAINT mapping_complete CHECK (
    (mapping <> 'group' OR (agent_group IS NOT NULL AND api_url IS NOT NULL))
    AND (mapping <> 'ids' OR cardinality(agent_ids) > 0)
    AND ((api_url IS NULL) = (api_username IS NULL) AND (api_url IS NULL) = (api_password_enc IS NULL)));

GRANT SELECT (mapping, agent_group, agent_ids, agent_ids_resolved_at, api_url, agents_synced_at, agents_error,
  test_requested_at, test_at, test_result) ON wazuh_pull_sources TO corevia_app;

-- Integrasi lain yang membaca indexer + pola index yang sama dengan agent yang mungkin tumpang tindih.
-- Tumpang tindih = alert satu agent bisa masuk ke dua integrasi (dua tenant). Pull ditolak selama ada konflik.
CREATE FUNCTION wazuh_mapping_conflicts(p_integration uuid) RETURNS TABLE (integration_id uuid, tenant_id uuid, name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT o.integration_id, o.tenant_id, i.name
    FROM wazuh_pull_sources s
    JOIN wazuh_pull_sources o ON o.integration_id <> s.integration_id
         AND lower(o.url) = lower(s.url) AND o.index_pattern = s.index_pattern
    JOIN integrations i ON i.id = o.integration_id AND i.enabled
   WHERE s.integration_id = p_integration
     AND (s.mapping = 'all' OR o.mapping = 'all'
          OR (s.mapping = 'group' AND o.mapping = 'group' AND s.agent_group = o.agent_group)
          OR s.agent_ids && o.agent_ids)
$$;

CREATE TABLE wazuh_agents (
  integration_id uuid NOT NULL REFERENCES wazuh_pull_sources ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  agent_id text NOT NULL CHECK (agent_id ~ '^[0-9]{3,8}$'),
  name text NOT NULL,
  ip text,
  status text NOT NULL,
  os_name text,
  os_version text,
  version text,
  groups text[] NOT NULL DEFAULT '{}',
  last_keepalive timestamptz,
  registered_at timestamptz,
  synced_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (integration_id, agent_id)
);
CREATE INDEX wazuh_agents_tenant ON wazuh_agents (tenant_id, status);
ALTER TABLE wazuh_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE wazuh_agents FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON wazuh_agents TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON wazuh_agents FOR SELECT TO corevia_app USING (tenant_id = app_tenant_id());
REVOKE INSERT, UPDATE, DELETE ON wazuh_agents FROM corevia_app;

-- Status mapping untuk UI (tanpa membuka integrasi tenant lain: hanya jumlah konflik).
CREATE FUNCTION app_wazuh_mapping_conflict_count(p_integration uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT count(*)::int FROM wazuh_mapping_conflicts(p_integration)
   WHERE EXISTS (SELECT 1 FROM wazuh_pull_sources s WHERE s.integration_id = p_integration AND s.tenant_id = app_tenant_id())
$$;

-- Minta tes koneksi: Platform Admin, Tenant Admin, atau Security Engineer tenant itu. Dicatat di audit.
CREATE FUNCTION app_wazuh_request_test(p_integration uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid;
BEGIN
  SELECT tenant_id INTO t FROM wazuh_pull_sources WHERE integration_id = p_integration AND tenant_id = app_tenant_id();
  IF t IS NULL OR app_user_id() IS NULL OR NOT (app_is_platform_admin() OR EXISTS (
       SELECT 1 FROM memberships WHERE tenant_id = t AND user_id = app_user_id() AND role IN ('tenant_admin', 'security_engineer'))) THEN
    RAISE EXCEPTION 'tidak berhak menguji integrasi ini' USING ERRCODE = '42501';
  END IF;
  UPDATE wazuh_pull_sources SET test_requested_at = now() WHERE integration_id = p_integration;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'integration.test', jsonb_build_object('integration_id', p_integration));
END $$;

-- ---------- Untuk worker (role corevia_app, lihat architecture.md §9) ----------

-- Semua sumber + kredensial terenkripsi, untuk sinkron agent dan tes koneksi.
CREATE FUNCTION app_wazuh_sources() RETURNS TABLE (
  integration_id uuid, tenant_id uuid, name text, url text, username text, password_enc bytea, index_pattern text,
  ca_pem text, insecure_tls boolean, mapping text, agent_group text, agent_ids text[],
  api_url text, api_username text, api_password_enc bytea, agents_synced_at timestamptz, test_requested_at timestamptz, test_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.integration_id, s.tenant_id, i.name, s.url, s.username, s.password_enc, s.index_pattern, s.ca_pem, s.insecure_tls,
         s.mapping, s.agent_group, s.agent_ids, s.api_url, s.api_username, s.api_password_enc, s.agents_synced_at,
         s.test_requested_at, s.test_at
    FROM wazuh_pull_sources s JOIN integrations i ON i.id = s.integration_id
   WHERE i.enabled ORDER BY s.integration_id
$$;

-- Ganti snapshot agent sekaligus. Untuk mapping group, daftar id ikut diperbarui dari hasil API.
CREATE FUNCTION app_wazuh_store_agents(p_integration uuid, p_agents jsonb, p_resolved_ids text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid;
BEGIN
  SELECT tenant_id INTO t FROM wazuh_pull_sources WHERE integration_id = p_integration;
  IF t IS NULL THEN RETURN; END IF;
  DELETE FROM wazuh_agents WHERE integration_id = p_integration;
  INSERT INTO wazuh_agents (integration_id, tenant_id, agent_id, name, ip, status, os_name, os_version, version, groups, last_keepalive, registered_at)
  SELECT p_integration, t, a->>'id', left(a->>'name', 256), left(a->>'ip', 64), left(coalesce(a->>'status', 'unknown'), 32),
         left(a->>'os_name', 128), left(a->>'os_version', 128), left(a->>'version', 64),
         coalesce(ARRAY(SELECT left(g, 128) FROM jsonb_array_elements_text(coalesce(a->'groups', '[]')) g LIMIT 50), '{}'),
         (a->>'last_keepalive')::timestamptz, (a->>'registered_at')::timestamptz
    FROM jsonb_array_elements(p_agents) a
   WHERE a->>'id' ~ '^[0-9]{3,8}$';
  UPDATE wazuh_pull_sources SET agents_synced_at = now(), agents_error = NULL,
    agent_ids = CASE WHEN mapping = 'group' AND p_resolved_ids IS NOT NULL THEN p_resolved_ids ELSE agent_ids END,
    agent_ids_resolved_at = CASE WHEN mapping = 'group' AND p_resolved_ids IS NOT NULL THEN now() ELSE agent_ids_resolved_at END
   WHERE integration_id = p_integration;
END $$;

CREATE FUNCTION app_wazuh_agents_failure(p_integration uuid, p_error text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET agents_error = left(p_error, 500), agents_synced_at = now() WHERE integration_id = p_integration
$$;

CREATE FUNCTION app_wazuh_test_result(p_integration uuid, p_result jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET test_result = p_result, test_at = now() WHERE integration_id = p_integration
$$;

-- Pull: sertakan mapping, dan lewati sumber yang mapping-nya bentrok.
DROP FUNCTION app_wazuh_pull_due();
CREATE FUNCTION app_wazuh_pull_due() RETURNS TABLE (
  integration_id uuid, tenant_id uuid, name text, url text, username text, password_enc bytea,
  index_pattern text, ca_pem text, insecure_tls boolean, checkpoint jsonb, mapping text, agent_ids text[], conflicts text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.integration_id, s.tenant_id, i.name, s.url, s.username, s.password_enc, s.index_pattern, s.ca_pem, s.insecure_tls,
         s.checkpoint, s.mapping, s.agent_ids,
         ARRAY(SELECT c.name FROM wazuh_mapping_conflicts(s.integration_id) c)
    FROM wazuh_pull_sources s JOIN integrations i ON i.id = s.integration_id
   WHERE i.enabled
     AND (greatest(s.last_success_at, s.last_error_at) IS NULL
          OR greatest(s.last_success_at, s.last_error_at) < now() - make_interval(secs => s.interval_seconds))
   ORDER BY s.integration_id
$$;

REVOKE ALL ON FUNCTION wazuh_mapping_conflicts(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_wazuh_mapping_conflict_count(uuid), app_wazuh_request_test(uuid), app_wazuh_sources(),
  app_wazuh_store_agents(uuid, jsonb, text[]), app_wazuh_agents_failure(uuid, text), app_wazuh_test_result(uuid, jsonb),
  app_wazuh_pull_due() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_wazuh_mapping_conflict_count(uuid), app_wazuh_request_test(uuid), app_wazuh_sources(),
  app_wazuh_store_agents(uuid, jsonb, text[]), app_wazuh_agents_failure(uuid, text), app_wazuh_test_result(uuid, jsonb),
  app_wazuh_pull_due() TO corevia_app;
