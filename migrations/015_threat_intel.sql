-- Threat intelligence: daftar indikator (IOC) per tenant. Pencocokan ke event dilakukan core-api
-- saat query (OpenSearch), jadi IOC baru langsung berlaku juga untuk log lama yang masih tersimpan.
-- Baca: semua anggota tenant. Tulis: role selain viewer dan Platform Admin (app_can_write), lewat fungsi + audit.

CREATE TABLE iocs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  type text NOT NULL CHECK (type IN ('ip', 'domain', 'hash', 'url')),
  value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 500),   -- sudah dinormalisasi core-api
  severity text NOT NULL DEFAULT 'high' CHECK (severity IN ('critical','high','medium','low')),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
  enabled boolean NOT NULL DEFAULT true,
  expires_at timestamptz,
  created_by uuid REFERENCES users ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, type, value)
);
CREATE INDEX iocs_tenant ON iocs (tenant_id, created_at DESC);
ALTER TABLE iocs ENABLE ROW LEVEL SECURITY;
ALTER TABLE iocs FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON iocs TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON iocs FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
GRANT SELECT ON iocs TO corevia_app;

-- Tambah banyak IOC sekaligus. p_items: [{type, value, severity, description}], maks. 1000 per panggilan,
-- maks. 5000 per tenant. Duplikat dilewati. Mengembalikan jumlah yang benar-benar ditambahkan.
CREATE FUNCTION app_add_iocs(p_items jsonb, p_expires_at timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); added integer; total integer;
BEGIN
  IF t IS NULL OR NOT app_can_write() THEN
    RAISE EXCEPTION 'tidak berhak menambah IOC' USING ERRCODE = '42501';
  END IF;
  IF jsonb_typeof(p_items) <> 'array' OR jsonb_array_length(p_items) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'daftar IOC 1-1000 item' USING ERRCODE = '23514';
  END IF;
  IF p_expires_at IS NOT NULL AND p_expires_at <= now() THEN
    RAISE EXCEPTION 'kedaluwarsa harus di masa depan' USING ERRCODE = '23514';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('iocs:' || t::text));
  WITH ins AS (
    INSERT INTO iocs (tenant_id, type, value, severity, description, expires_at, created_by)
    SELECT t, x.type, x.value, coalesce(x.severity, 'high'), coalesce(btrim(x.description), ''), p_expires_at, app_user_id()
      FROM jsonb_to_recordset(p_items) AS x(type text, value text, severity text, description text)
    ON CONFLICT (tenant_id, type, value) DO NOTHING
    RETURNING type, value)
  SELECT count(*) INTO added FROM ins;
  SELECT count(*) INTO total FROM iocs WHERE tenant_id = t;
  IF total > 5000 THEN
    RAISE EXCEPTION 'maksimal 5000 IOC per tenant' USING ERRCODE = '54000';
  END IF;
  IF added > 0 THEN
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), 'ioc.add', jsonb_build_object('added', added, 'submitted', jsonb_array_length(p_items),
        'sample', (SELECT jsonb_agg(e) FROM (SELECT e FROM jsonb_array_elements(p_items) e LIMIT 5) s), 'expires_at', p_expires_at));
  END IF;
  RETURN added;
END $$;

CREATE FUNCTION app_set_ioc_enabled(p_id uuid, p_enabled boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); typ text; val text; old boolean;
BEGIN
  IF t IS NULL OR NOT app_can_write() THEN
    RAISE EXCEPTION 'tidak berhak mengubah IOC' USING ERRCODE = '42501';
  END IF;
  SELECT type, value, enabled INTO typ, val, old FROM iocs WHERE id = p_id AND tenant_id = t FOR UPDATE;
  IF typ IS NULL THEN
    RAISE EXCEPTION 'IOC tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  IF old IS DISTINCT FROM p_enabled THEN
    UPDATE iocs SET enabled = p_enabled WHERE id = p_id;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), 'ioc.update', jsonb_build_object('ioc_id', p_id, 'type', typ, 'value', val, 'enabled', p_enabled));
  END IF;
END $$;

CREATE FUNCTION app_delete_ioc(p_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); typ text; val text;
BEGIN
  IF t IS NULL OR NOT app_can_write() THEN
    RAISE EXCEPTION 'tidak berhak menghapus IOC' USING ERRCODE = '42501';
  END IF;
  DELETE FROM iocs WHERE id = p_id AND tenant_id = t RETURNING type, value INTO typ, val;
  IF typ IS NULL THEN
    RAISE EXCEPTION 'IOC tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'ioc.delete', jsonb_build_object('ioc_id', p_id, 'type', typ, 'value', val));
END $$;

REVOKE ALL ON FUNCTION app_add_iocs(jsonb, timestamptz), app_set_ioc_enabled(uuid, boolean), app_delete_ioc(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_add_iocs(jsonb, timestamptz), app_set_ioc_enabled(uuid, boolean), app_delete_ioc(uuid) TO corevia_app;
