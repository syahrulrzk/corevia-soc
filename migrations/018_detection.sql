-- Deteksi otomatis: aturan per tenant dijalankan worker tiap menit terhadap OpenSearch, hasilnya alert
-- (dengan dedup), dan alert baru dikirim ke channel notifikasi tenant (webhook, Telegram).
-- Kelola aturan & channel: Platform Admin, Tenant Admin, Security Engineer (app_can_manage_integrations).
-- Tangani alert (acknowledge/tutup/jadikan insiden): semua role selain viewer (app_can_write).

CREATE TABLE detection_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 3 AND 120),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
  kind text NOT NULL CHECK (kind IN ('threshold', 'ioc')),
  severity text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  enabled boolean NOT NULL DEFAULT true,
  -- Filter event (threshold): {q, severity, source, host, category, tactic}; divalidasi core-api.
  filters jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(filters) = 'object'),
  group_by text CHECK (group_by IS NULL OR group_by IN ('source_ip','destination_ip','hostname','source_name','event_category','mitre_tactic')),
  threshold integer NOT NULL DEFAULT 1 CHECK (threshold BETWEEN 1 AND 100000),
  window_minutes integer NOT NULL DEFAULT 5 CHECK (window_minutes BETWEEN 1 AND 1440),
  suppress_minutes integer NOT NULL DEFAULT 60 CHECK (suppress_minutes BETWEEN 5 AND 10080),
  mitre text[] NOT NULL DEFAULT '{}',
  template text,
  last_run_at timestamptz,
  last_error text,
  created_by uuid REFERENCES users ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (id, tenant_id)
);
-- Satu aturan IOC per tenant cukup (mencakup semua IOC aktif).
CREATE UNIQUE INDEX detection_rules_one_ioc ON detection_rules (tenant_id) WHERE kind = 'ioc';

CREATE TABLE alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  rule_id uuid,
  rule_name text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 300),
  group_value text NOT NULL DEFAULT '' CHECK (char_length(group_value) <= 500),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed')),
  event_count integer NOT NULL DEFAULT 0,
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  event_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(event_ids) <= 20),
  incident_id uuid REFERENCES incidents ON DELETE SET NULL,
  handled_by uuid REFERENCES users ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (rule_id, tenant_id) REFERENCES detection_rules (id, tenant_id) ON DELETE SET NULL (rule_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants ON DELETE CASCADE
);
CREATE INDEX alerts_tenant ON alerts (tenant_id, status, last_seen DESC);
CREATE INDEX alerts_dedup ON alerts (rule_id, group_value, last_seen DESC) WHERE status <> 'closed';

CREATE TABLE notification_channels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 100),
  kind text NOT NULL CHECK (kind IN ('webhook', 'telegram')),
  target text NOT NULL CHECK (char_length(target) BETWEEN 1 AND 500), -- URL webhook atau chat_id Telegram
  secret_enc bytea,                                                   -- token bot Telegram / secret HMAC webhook (terenkripsi)
  min_severity text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('critical','high','medium','low')),
  enabled boolean NOT NULL DEFAULT true,
  last_sent_at timestamptz,
  last_error text,
  created_by uuid REFERENCES users ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  CHECK (kind <> 'telegram' OR secret_enc IS NOT NULL)
);

ALTER TABLE detection_rules ENABLE ROW LEVEL SECURITY; ALTER TABLE detection_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY; ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY; ALTER TABLE notification_channels FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON detection_rules TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON alerts TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON notification_channels TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON detection_rules FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_read ON alerts FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_read ON notification_channels FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
GRANT SELECT ON detection_rules, alerts TO corevia_app;
GRANT SELECT (id, tenant_id, name, kind, target, min_severity, enabled, last_sent_at, last_error, created_by, created_at) ON notification_channels TO corevia_app;

-- ---------- Untuk aplikasi (core-api), dengan izin + audit ----------

CREATE FUNCTION app_require_detection_manager() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant();
BEGIN
  IF t IS NULL OR NOT app_can_manage_integrations(t) THEN
    RAISE EXCEPTION 'tidak berhak mengelola deteksi' USING ERRCODE = '42501';
  END IF;
  RETURN t;
END $$;

-- Buat/ubah aturan. p_id NULL = buat. Audit mencatat definisi aturan.
CREATE FUNCTION app_save_rule(p_id uuid, p_name text, p_description text, p_kind text, p_severity text, p_enabled boolean,
  p_filters jsonb, p_group_by text, p_threshold integer, p_window integer, p_suppress integer, p_mitre text[], p_template text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_detection_manager(); rid uuid; def jsonb;
BEGIN
  def := jsonb_build_object('name', btrim(p_name), 'kind', p_kind, 'severity', p_severity, 'enabled', p_enabled, 'filters', p_filters,
    'group_by', p_group_by, 'threshold', p_threshold, 'window_minutes', p_window, 'suppress_minutes', p_suppress, 'template', p_template);
  IF p_id IS NULL THEN
    INSERT INTO detection_rules (tenant_id, name, description, kind, severity, enabled, filters, group_by, threshold, window_minutes,
      suppress_minutes, mitre, template, created_by)
    VALUES (t, btrim(p_name), btrim(p_description), p_kind, p_severity, p_enabled, p_filters, p_group_by, p_threshold, p_window,
      p_suppress, coalesce(p_mitre, '{}'), p_template, app_user_id())
    RETURNING id INTO rid;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (t, app_user_id(), 'detection.create', def || jsonb_build_object('rule_id', rid));
  ELSE
    UPDATE detection_rules SET name = btrim(p_name), description = btrim(p_description), severity = p_severity, enabled = p_enabled,
      filters = p_filters, group_by = p_group_by, threshold = p_threshold, window_minutes = p_window, suppress_minutes = p_suppress,
      mitre = coalesce(p_mitre, '{}'), updated_at = now(), last_error = NULL
     WHERE id = p_id AND tenant_id = t AND kind = p_kind
    RETURNING id INTO rid;
    IF rid IS NULL THEN
      RAISE EXCEPTION 'aturan tidak ditemukan' USING ERRCODE = 'P0002';
    END IF;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (t, app_user_id(), 'detection.update', def || jsonb_build_object('rule_id', rid));
  END IF;
  RETURN rid;
END $$;

CREATE FUNCTION app_delete_rule(p_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_detection_manager(); n text;
BEGIN
  DELETE FROM detection_rules WHERE id = p_id AND tenant_id = t RETURNING name INTO n;
  IF n IS NULL THEN
    RAISE EXCEPTION 'aturan tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (t, app_user_id(), 'detection.delete', jsonb_build_object('rule_id', p_id, 'name', n));
END $$;

-- Ubah status alert. Status 'open' boleh dipakai untuk membuka ulang.
CREATE FUNCTION app_set_alert_status(p_id uuid, p_status text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); old text;
BEGIN
  IF t IS NULL OR NOT app_can_write() THEN
    RAISE EXCEPTION 'tidak berhak menangani alert' USING ERRCODE = '42501';
  END IF;
  IF p_status NOT IN ('open','acknowledged','closed') THEN
    RAISE EXCEPTION 'status tidak valid' USING ERRCODE = '23514';
  END IF;
  SELECT status INTO old FROM alerts WHERE id = p_id AND tenant_id = t FOR UPDATE;
  IF old IS NULL THEN
    RAISE EXCEPTION 'alert tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  IF old IS DISTINCT FROM p_status THEN
    UPDATE alerts SET status = p_status, handled_by = app_user_id(), updated_at = now() WHERE id = p_id;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), 'alert.update', jsonb_build_object('alert_id', p_id, 'changes', jsonb_build_object('status', jsonb_build_array(old, p_status))));
  END IF;
END $$;

-- Tautkan alert ke insiden yang baru dibuat (insiden + event dibuat core-api lewat RLS biasa).
CREATE FUNCTION app_link_alert_incident(p_alert uuid, p_incident uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant();
BEGIN
  IF t IS NULL OR NOT app_can_write() THEN
    RAISE EXCEPTION 'tidak berhak' USING ERRCODE = '42501';
  END IF;
  UPDATE alerts SET incident_id = p_incident, status = 'acknowledged', handled_by = app_user_id(), updated_at = now()
   WHERE id = p_alert AND tenant_id = t AND EXISTS (SELECT 1 FROM incidents WHERE id = p_incident AND tenant_id = t);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'alert tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'alert.incident', jsonb_build_object('alert_id', p_alert, 'incident_id', p_incident));
END $$;

-- p_id dibuat core-api (secret dienkripsi terikat ke "notify:<id>" sebelum disimpan). p_create = buat baru.
CREATE FUNCTION app_save_channel(p_id uuid, p_create boolean, p_name text, p_kind text, p_target text, p_secret_enc bytea, p_keep_secret boolean,
  p_min_severity text, p_enabled boolean) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_detection_manager(); cid uuid;
BEGIN
  IF p_create THEN
    INSERT INTO notification_channels (id, tenant_id, name, kind, target, secret_enc, min_severity, enabled, created_by)
      VALUES (p_id, t, btrim(p_name), p_kind, btrim(p_target), p_secret_enc, p_min_severity, p_enabled, app_user_id()) RETURNING id INTO cid;
  ELSE
    UPDATE notification_channels SET name = btrim(p_name), target = btrim(p_target), min_severity = p_min_severity, enabled = p_enabled,
      secret_enc = CASE WHEN p_keep_secret THEN secret_enc ELSE p_secret_enc END, last_error = NULL
     WHERE id = p_id AND tenant_id = t AND kind = p_kind RETURNING id INTO cid;
    IF cid IS NULL THEN
      RAISE EXCEPTION 'channel tidak ditemukan' USING ERRCODE = 'P0002';
    END IF;
  END IF;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), CASE WHEN p_create THEN 'notification.create' ELSE 'notification.update' END,
      jsonb_build_object('channel_id', cid, 'name', btrim(p_name), 'kind', p_kind, 'target', btrim(p_target), 'min_severity', p_min_severity,
        'enabled', p_enabled, 'secret_changed', NOT p_keep_secret));
  RETURN cid;
END $$;

CREATE FUNCTION app_delete_channel(p_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_detection_manager(); n text;
BEGIN
  DELETE FROM notification_channels WHERE id = p_id AND tenant_id = t RETURNING name INTO n;
  IF n IS NULL THEN
    RAISE EXCEPTION 'channel tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (t, app_user_id(), 'notification.delete', jsonb_build_object('channel_id', p_id, 'name', n));
END $$;

-- Kredensial channel untuk tombol "Kirim tes" (pengelola tenant aktif saja).
CREATE FUNCTION app_channel_secret(p_id uuid) RETURNS TABLE (kind text, target text, secret_enc bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_detection_manager();
BEGIN
  RETURN QUERY SELECT c.kind, c.target, c.secret_enc FROM notification_channels c WHERE c.id = p_id AND c.tenant_id = t;
END $$;

-- ---------- Untuk worker (tanpa user; tidak bisa dipanggil web karena web tak tahu tenant lain tanpa RLS) ----------
-- Catatan: role worker = corevia_app (lihat celah di architecture.md). Fungsi ini hanya mengembalikan definisi
-- aturan dan menulis hasil deteksi; kredensial channel tetap terenkripsi (kunci hanya di worker/core-api).

CREATE FUNCTION app_detection_due() RETURNS TABLE (id uuid, tenant_id uuid, tenant_name text, name text, kind text, severity text,
  filters jsonb, group_by text, threshold integer, window_minutes integer, suppress_minutes integer, last_run_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT r.id, r.tenant_id, t.name, r.name, r.kind, r.severity, r.filters, r.group_by, r.threshold, r.window_minutes, r.suppress_minutes, r.last_run_at
    FROM detection_rules r JOIN tenants t ON t.id = r.tenant_id
   WHERE r.enabled AND t.deleted_at IS NULL AND (r.last_run_at IS NULL OR r.last_run_at < now() - interval '55 seconds')
   ORDER BY r.last_run_at NULLS FIRST LIMIT 500
$$;

CREATE FUNCTION app_detection_iocs(p_tenant uuid) RETURNS TABLE (id uuid, type text, value text, severity text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT id, type, value, severity FROM iocs WHERE tenant_id = p_tenant AND enabled AND (expires_at IS NULL OR expires_at > now())
   ORDER BY created_at LIMIT 5000
$$;

CREATE FUNCTION app_detection_finish(p_rule uuid, p_run_at timestamptz, p_error text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE detection_rules SET last_run_at = p_run_at, last_error = left(p_error, 500) WHERE id = p_rule
$$;

-- Catat hasil deteksi. Alert terbuka untuk aturan + grup yang sama dalam jendela suppress diperbarui
-- (jumlah, waktu, event); selain itu alert baru dibuat. is_new = perlu notifikasi.
CREATE FUNCTION app_record_alert(p_rule uuid, p_group text, p_severity text, p_title text, p_count integer,
  p_first timestamptz, p_last timestamptz, p_event_ids text[]) RETURNS TABLE (alert_id uuid, is_new boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE r detection_rules; a alerts;
BEGIN
  SELECT * INTO r FROM detection_rules WHERE id = p_rule;
  IF r.id IS NULL THEN
    RAISE EXCEPTION 'aturan tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('alert:' || p_rule::text || ':' || coalesce(p_group, '')));
  SELECT * INTO a FROM alerts x WHERE x.rule_id = p_rule AND x.group_value = coalesce(p_group, '') AND x.status <> 'closed'
     AND x.last_seen > now() - make_interval(mins => r.suppress_minutes) ORDER BY x.last_seen DESC LIMIT 1 FOR UPDATE;
  IF a.id IS NOT NULL THEN
    -- Jendela geser: kejadian yang sama terhitung ulang tiap menit, jadi jumlah diambil maksimum, bukan dijumlah.
    UPDATE alerts SET event_count = greatest(event_count, p_count), last_seen = greatest(last_seen, p_last),
      first_seen = least(first_seen, p_first),
      event_ids = (SELECT coalesce(array_agg(e), '{}') FROM (SELECT DISTINCT e FROM unnest(event_ids || p_event_ids) e LIMIT 20) x),
      severity = CASE WHEN array_position(ARRAY['low','medium','high','critical'], p_severity) > array_position(ARRAY['low','medium','high','critical'], severity)
                      THEN p_severity ELSE severity END,
      updated_at = now()
     WHERE id = a.id;
    RETURN QUERY SELECT a.id, false;
    RETURN;
  END IF;
  INSERT INTO alerts (tenant_id, rule_id, rule_name, severity, title, group_value, event_count, first_seen, last_seen, event_ids)
    VALUES (r.tenant_id, r.id, r.name, p_severity, left(p_title, 300), coalesce(p_group, ''), p_count, p_first, p_last, p_event_ids[1:20])
    RETURNING id INTO a.id;
  RETURN QUERY SELECT a.id, true;
END $$;

CREATE FUNCTION app_notification_targets(p_tenant uuid, p_severity text) RETURNS TABLE (id uuid, kind text, target text, secret_enc bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT id, kind, target, secret_enc FROM notification_channels
   WHERE tenant_id = p_tenant AND enabled
     AND array_position(ARRAY['low','medium','high','critical'], p_severity) >= array_position(ARRAY['low','medium','high','critical'], min_severity)
$$;

CREATE FUNCTION app_notification_result(p_channel uuid, p_error text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE notification_channels SET last_sent_at = CASE WHEN p_error IS NULL THEN now() ELSE last_sent_at END, last_error = left(p_error, 500)
   WHERE id = p_channel
$$;

REVOKE ALL ON FUNCTION app_require_detection_manager(), app_save_rule(uuid, text, text, text, text, boolean, jsonb, text, integer, integer, integer, text[], text),
  app_delete_rule(uuid), app_set_alert_status(uuid, text), app_link_alert_incident(uuid, uuid),
  app_save_channel(uuid, boolean, text, text, text, bytea, boolean, text, boolean), app_delete_channel(uuid), app_channel_secret(uuid),
  app_detection_due(), app_detection_iocs(uuid), app_detection_finish(uuid, timestamptz, text),
  app_record_alert(uuid, text, text, text, integer, timestamptz, timestamptz, text[]),
  app_notification_targets(uuid, text), app_notification_result(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_save_rule(uuid, text, text, text, text, boolean, jsonb, text, integer, integer, integer, text[], text),
  app_delete_rule(uuid), app_set_alert_status(uuid, text), app_link_alert_incident(uuid, uuid),
  app_save_channel(uuid, boolean, text, text, text, bytea, boolean, text, boolean), app_delete_channel(uuid), app_channel_secret(uuid),
  app_detection_due(), app_detection_iocs(uuid), app_detection_finish(uuid, timestamptz, text),
  app_record_alert(uuid, text, text, text, integer, timestamptz, timestamptz, text[]),
  app_notification_targets(uuid, text), app_notification_result(uuid, text) TO corevia_app;
