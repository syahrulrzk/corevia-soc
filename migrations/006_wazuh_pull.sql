-- Wazuh pull: worker menarik alert dari Wazuh Indexer (API kompatibel OpenSearch).
-- Integrasi pull tidak punya API key (key_hash NULL), jadi tidak pernah cocok di ingest-api.
ALTER TABLE integrations ALTER COLUMN key_hash DROP NOT NULL;

CREATE TABLE wazuh_pull_sources (
  integration_id uuid PRIMARY KEY REFERENCES integrations ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  url text NOT NULL CHECK (url ~ '^https?://[^/?#@\s]+$'),          -- tanpa path, query, atau kredensial
  username text NOT NULL CHECK (length(username) BETWEEN 1 AND 128),
  password_enc bytea NOT NULL,                                        -- AES-256-GCM: nonce(12) || ciphertext
  index_pattern text NOT NULL DEFAULT 'wazuh-alerts-*' CHECK (index_pattern ~ '^[a-z0-9][a-z0-9._*-]{0,127}$'),
  ca_pem text,                                                        -- NULL: CA sistem
  insecure_tls boolean NOT NULL DEFAULT false,                        -- hanya dihormati jika WAZUH_ALLOW_INSECURE=1
  interval_seconds integer NOT NULL DEFAULT 60 CHECK (interval_seconds BETWEEN 15 AND 3600),
  checkpoint jsonb,                                                   -- nilai sort terakhir untuk search_after
  last_event_at timestamptz,
  last_success_at timestamptz,
  last_error text,
  last_error_at timestamptz,
  pulled_total bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
-- tenant_id wajib sama dengan tenant integrasinya.
CREATE FUNCTION wazuh_pull_tenant_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM (SELECT tenant_id FROM integrations WHERE id = NEW.integration_id) THEN
    RAISE EXCEPTION 'tenant tidak cocok dengan integrasi' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER wazuh_pull_tenant_guard BEFORE INSERT OR UPDATE OF tenant_id, integration_id ON wazuh_pull_sources
  FOR EACH ROW EXECUTE FUNCTION wazuh_pull_tenant_guard();

ALTER TABLE wazuh_pull_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE wazuh_pull_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON wazuh_pull_sources TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON wazuh_pull_sources FOR SELECT TO corevia_app USING (tenant_id = app_tenant_id());
-- Web hanya membaca status; kredensial dan CA tidak pernah terbaca oleh role aplikasi.
REVOKE ALL ON wazuh_pull_sources FROM corevia_app;
GRANT SELECT (integration_id, tenant_id, url, index_pattern, interval_seconds, last_event_at, last_success_at,
  last_error, last_error_at, pulled_total) ON wazuh_pull_sources TO corevia_app;

-- Untuk worker. Catatan: worker memakai role corevia_app yang sama dengan web (lihat architecture.md §9).
CREATE FUNCTION app_wazuh_pull_due() RETURNS TABLE (
  integration_id uuid, tenant_id uuid, name text, url text, username text, password_enc bytea,
  index_pattern text, ca_pem text, insecure_tls boolean, checkpoint jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.integration_id, s.tenant_id, i.name, s.url, s.username, s.password_enc, s.index_pattern, s.ca_pem, s.insecure_tls, s.checkpoint
    FROM wazuh_pull_sources s JOIN integrations i ON i.id = s.integration_id
   WHERE i.enabled
     AND (greatest(s.last_success_at, s.last_error_at) IS NULL
          OR greatest(s.last_success_at, s.last_error_at) < now() - make_interval(secs => s.interval_seconds))
   ORDER BY s.integration_id
$$;

-- Checkpoint maju hanya setelah event ter-ack broker (at-least-once; dedup lewat event_id).
CREATE FUNCTION app_wazuh_pull_success(p_integration uuid, p_checkpoint jsonb, p_last_event timestamptz, p_count integer)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET
    checkpoint = coalesce(p_checkpoint, checkpoint),
    last_event_at = coalesce(p_last_event, last_event_at),
    last_success_at = now(), last_error = NULL,
    pulled_total = pulled_total + greatest(p_count, 0)
  WHERE integration_id = p_integration
$$;

CREATE FUNCTION app_wazuh_pull_failure(p_integration uuid, p_error text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET last_error = left(p_error, 500), last_error_at = now() WHERE integration_id = p_integration
$$;

REVOKE ALL ON FUNCTION app_wazuh_pull_due(), app_wazuh_pull_success(uuid, jsonb, timestamptz, integer),
  app_wazuh_pull_failure(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_wazuh_pull_due(), app_wazuh_pull_success(uuid, jsonb, timestamptz, integer),
  app_wazuh_pull_failure(uuid, text) TO corevia_app;
