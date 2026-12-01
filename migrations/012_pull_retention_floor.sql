-- Pull tidak menarik alert yang lebih tua dari retensi tenant: data itu akan langsung dihapus lagi
-- oleh worker retensi. Tanpa batas ini, integrasi baru menarik seluruh riwayat indexer (bisa jutaan alert).
DROP FUNCTION app_wazuh_pull_due();
CREATE FUNCTION app_wazuh_pull_due() RETURNS TABLE (
  integration_id uuid, tenant_id uuid, name text, url text, username text, password_enc bytea,
  index_pattern text, ca_pem text, insecure_tls boolean, checkpoint jsonb, mapping text, agent_ids text[], conflicts text[],
  retention_days integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.integration_id, s.tenant_id, i.name, s.url, s.username, s.password_enc, s.index_pattern, s.ca_pem, s.insecure_tls,
         s.checkpoint, s.mapping, s.agent_ids,
         ARRAY(SELECT c.name FROM wazuh_mapping_conflicts(s.integration_id) c), t.retention_days
    FROM wazuh_pull_sources s
    JOIN integrations i ON i.id = s.integration_id
    JOIN tenants t ON t.id = s.tenant_id AND t.deleted_at IS NULL
   WHERE i.enabled
     AND (greatest(s.last_success_at, s.last_error_at) IS NULL
          OR greatest(s.last_success_at, s.last_error_at) < now() - make_interval(secs => s.interval_seconds))
   ORDER BY s.integration_id
$$;
REVOKE ALL ON FUNCTION app_wazuh_pull_due() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_wazuh_pull_due() TO corevia_app;
