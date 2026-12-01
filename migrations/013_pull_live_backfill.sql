-- Pull "live dulu, riwayat belakangan": SOC butuh alert terbaru segera.
--   live     : maju dari live_from (awal = 1 jam sebelum tarikan pertama), checkpoint lama tetap dipakai.
--   backfill : mundur dari live_from sampai batas (backfill_days, tidak melewati retensi tenant).
ALTER TABLE wazuh_pull_sources
  ADD COLUMN live_from timestamptz,
  ADD COLUMN backfill_days integer NOT NULL DEFAULT 7 CHECK (backfill_days IN (0, 1, 7, 30, 90)),
  ADD COLUMN backfill_cursor jsonb,
  ADD COLUMN backfill_position timestamptz,
  ADD COLUMN backfill_done boolean NOT NULL DEFAULT false;

GRANT SELECT (live_from, backfill_days, backfill_position, backfill_done) ON wazuh_pull_sources TO corevia_app;

-- Sumber yang sudah ada mulai ulang dengan strategi baru. Alert yang sudah masuk tidak terduplikasi (event_id deterministik).
UPDATE wazuh_pull_sources SET checkpoint = NULL, live_from = NULL, backfill_cursor = NULL, backfill_position = NULL, backfill_done = false;

DROP FUNCTION app_wazuh_pull_due();
CREATE FUNCTION app_wazuh_pull_due() RETURNS TABLE (
  integration_id uuid, tenant_id uuid, name text, url text, username text, password_enc bytea,
  index_pattern text, ca_pem text, insecure_tls boolean, checkpoint jsonb, mapping text, agent_ids text[], conflicts text[],
  retention_days integer, live_from timestamptz, backfill_days integer, backfill_cursor jsonb, backfill_done boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.integration_id, s.tenant_id, i.name, s.url, s.username, s.password_enc, s.index_pattern, s.ca_pem, s.insecure_tls,
         s.checkpoint, s.mapping, s.agent_ids,
         ARRAY(SELECT c.name FROM wazuh_mapping_conflicts(s.integration_id) c), t.retention_days,
         s.live_from, s.backfill_days, s.backfill_cursor, s.backfill_done
    FROM wazuh_pull_sources s
    JOIN integrations i ON i.id = s.integration_id
    JOIN tenants t ON t.id = s.tenant_id AND t.deleted_at IS NULL
   WHERE i.enabled
     AND (greatest(s.last_success_at, s.last_error_at) IS NULL
          OR greatest(s.last_success_at, s.last_error_at) < now() - make_interval(secs => s.interval_seconds))
   ORDER BY s.integration_id
$$;

CREATE FUNCTION app_wazuh_live_start(p_integration uuid, p_from timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET live_from = p_from WHERE integration_id = p_integration AND live_from IS NULL
$$;

-- Progres backfill setelah satu halaman ter-ack broker.
CREATE FUNCTION app_wazuh_backfill_progress(p_integration uuid, p_cursor jsonb, p_position timestamptz, p_count integer, p_done boolean) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE wazuh_pull_sources SET
    backfill_cursor = coalesce(p_cursor, backfill_cursor),
    backfill_position = coalesce(p_position, backfill_position),
    backfill_done = p_done,
    pulled_total = pulled_total + greatest(p_count, 0)
  WHERE integration_id = p_integration
$$;

-- Atur rentang riwayat. Diperpanjang = backfill dilanjutkan dari posisi terakhir.
CREATE FUNCTION app_set_wazuh_backfill(p_integration uuid, p_days integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id();
BEGIN
  IF t IS NULL OR NOT app_can_manage_integrations(t) THEN
    RAISE EXCEPTION 'tidak berhak mengubah integrasi' USING ERRCODE = '42501';
  END IF;
  UPDATE wazuh_pull_sources SET
    backfill_done = CASE WHEN p_days > backfill_days THEN false ELSE backfill_done END,
    backfill_days = p_days
  WHERE integration_id = p_integration AND tenant_id = t;
END $$;

REVOKE ALL ON FUNCTION app_wazuh_pull_due(), app_wazuh_live_start(uuid, timestamptz),
  app_wazuh_backfill_progress(uuid, jsonb, timestamptz, integer, boolean), app_set_wazuh_backfill(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_wazuh_pull_due(), app_wazuh_live_start(uuid, timestamptz),
  app_wazuh_backfill_progress(uuid, jsonb, timestamptz, integer, boolean), app_set_wazuh_backfill(uuid, integer) TO corevia_app;
