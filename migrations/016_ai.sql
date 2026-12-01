-- AI SOC. Konfigurasi model per tenant (opt-in: mati sampai Tenant Admin/Platform Admin menyalakannya),
-- riwayat percakapan, kuota harian, dan audit. API key dienkripsi core-api (AES-256-GCM, terikat ke
-- "ai:<tenant_id>"); kolomnya tidak bisa dibaca role aplikasi kecuali lewat app_ai_secret().

CREATE TABLE tenant_ai_settings (
  tenant_id uuid PRIMARY KEY REFERENCES tenants ON DELETE CASCADE,
  enabled boolean NOT NULL DEFAULT false,
  provider text NOT NULL CHECK (provider IN ('anthropic', 'openai', 'gemini', 'openai_compatible')),
  base_url text CHECK (base_url IS NULL OR char_length(base_url) <= 300),
  model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 200),
  api_key_enc bytea,
  key_hint text CHECK (key_hint IS NULL OR char_length(key_hint) <= 8),
  daily_limit integer NOT NULL DEFAULT 50 CHECK (daily_limit BETWEEN 1 AND 1000),
  updated_by uuid REFERENCES users ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((provider = 'openai_compatible') = (base_url IS NOT NULL))
);
ALTER TABLE tenant_ai_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_ai_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON tenant_ai_settings TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON tenant_ai_settings FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
GRANT SELECT (tenant_id, enabled, provider, base_url, model, key_hint, daily_limit, updated_by, updated_at) ON tenant_ai_settings TO corevia_app;

CREATE TABLE ai_conversations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (id, tenant_id)
);
CREATE INDEX ai_conversations_user ON ai_conversations (tenant_id, user_id, updated_at DESC);

CREATE TABLE ai_messages (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  conversation_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  question text NOT NULL CHECK (char_length(question) BETWEEN 1 AND 4000),
  answer text NOT NULL DEFAULT '',
  steps jsonb NOT NULL DEFAULT '[]',     -- tool yang dijalankan: nama, parameter, ringkasan hasil
  status text NOT NULL CHECK (status IN ('ok', 'error', 'refused', 'limit')),
  provider text NOT NULL,
  model text NOT NULL,
  usage jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (conversation_id, tenant_id) REFERENCES ai_conversations (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ai_messages_conv ON ai_messages (conversation_id, id);
CREATE INDEX ai_messages_quota ON ai_messages (tenant_id, created_at);

-- Percakapan hanya terlihat oleh pemiliknya, di tenant aktif.
ALTER TABLE ai_conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_conversations FORCE ROW LEVEL SECURITY;
ALTER TABLE ai_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON ai_conversations TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON ai_messages TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY own_read ON ai_conversations FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant() AND user_id = app_user_id());
CREATE POLICY own_read ON ai_messages FOR SELECT TO corevia_app USING (
  tenant_id = app_current_tenant() AND EXISTS (SELECT 1 FROM ai_conversations c WHERE c.id = conversation_id AND c.user_id = app_user_id()));
GRANT SELECT ON ai_conversations, ai_messages TO corevia_app;

CREATE FUNCTION app_ai_used_today(p_tenant uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT count(*)::int FROM ai_messages WHERE tenant_id = p_tenant AND created_at >= date_trunc('day', now() AT TIME ZONE 'Asia/Jakarta') AT TIME ZONE 'Asia/Jakarta'
$$;

-- Simpan konfigurasi. p_key_enc NULL + p_keep_key = pakai key lama. Audit tanpa key.
CREATE FUNCTION app_set_ai_settings(p_enabled boolean, p_provider text, p_base_url text, p_model text,
  p_key_enc bytea, p_key_hint text, p_keep_key boolean, p_daily_limit integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); old tenant_ai_settings; key bytea; hint text;
BEGIN
  IF t IS NULL OR NOT app_can_manage_tenant(t) THEN
    RAISE EXCEPTION 'tidak berhak mengubah pengaturan AI' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO old FROM tenant_ai_settings WHERE tenant_id = t FOR UPDATE;
  IF p_keep_key AND old.tenant_id IS NOT NULL AND old.provider = p_provider THEN
    key := old.api_key_enc; hint := old.key_hint;
  ELSE
    key := p_key_enc; hint := p_key_hint;
  END IF;
  IF key IS NULL AND p_provider <> 'openai_compatible' THEN
    RAISE EXCEPTION 'API key wajib untuk provider ini' USING ERRCODE = '23514';
  END IF;
  INSERT INTO tenant_ai_settings (tenant_id, enabled, provider, base_url, model, api_key_enc, key_hint, daily_limit, updated_by, updated_at)
    VALUES (t, p_enabled, p_provider, nullif(p_base_url, ''), btrim(p_model), key, hint, p_daily_limit, app_user_id(), now())
  ON CONFLICT (tenant_id) DO UPDATE SET enabled = excluded.enabled, provider = excluded.provider, base_url = excluded.base_url,
    model = excluded.model, api_key_enc = excluded.api_key_enc, key_hint = excluded.key_hint, daily_limit = excluded.daily_limit,
    updated_by = excluded.updated_by, updated_at = excluded.updated_at;
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'ai.settings', jsonb_build_object('enabled', p_enabled, 'provider', p_provider, 'base_url', nullif(p_base_url, ''),
      'model', btrim(p_model), 'daily_limit', p_daily_limit, 'key_changed', NOT (p_keep_key AND old.provider = p_provider),
      'previous', CASE WHEN old.tenant_id IS NULL THEN NULL ELSE jsonb_build_object('enabled', old.enabled, 'provider', old.provider, 'model', old.model) END));
END $$;

-- Untuk core-api saja: kredensial terenkripsi tenant aktif, hanya jika AI menyala dan kuota masih ada.
-- (Role aplikasi web sama, tetapi tanpa kunci dekripsi yang hanya dimiliki core-api/worker.)
CREATE FUNCTION app_ai_begin() RETURNS TABLE (provider text, base_url text, model text, api_key_enc bytea, used integer, daily_limit integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); s tenant_ai_settings; n integer;
BEGIN
  IF t IS NULL OR app_user_id() IS NULL THEN
    RAISE EXCEPTION 'tenant tidak bisa diakses' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO s FROM tenant_ai_settings x WHERE x.tenant_id = t;
  IF s.tenant_id IS NULL OR NOT s.enabled THEN
    RAISE EXCEPTION 'AI belum diaktifkan untuk tenant ini' USING ERRCODE = '55000';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('ai:' || t::text));
  n := app_ai_used_today(t);
  IF n >= s.daily_limit THEN
    RAISE EXCEPTION 'kuota AI harian habis' USING ERRCODE = '54000';
  END IF;
  RETURN QUERY SELECT s.provider, s.base_url, s.model, s.api_key_enc, n, s.daily_limit;
END $$;

-- Kredensial untuk deteksi model saat menyimpan ulang tanpa mengetik key lagi (hanya pengelola tenant).
CREATE FUNCTION app_ai_secret() RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant();
BEGIN
  IF t IS NULL OR NOT app_can_manage_tenant(t) THEN
    RAISE EXCEPTION 'tidak berhak' USING ERRCODE = '42501';
  END IF;
  RETURN (SELECT api_key_enc FROM tenant_ai_settings WHERE tenant_id = t);
END $$;

-- Simpan satu tanya-jawab (percakapan baru jika p_conversation NULL) dan catat audit.
CREATE FUNCTION app_ai_save(p_conversation uuid, p_question text, p_answer text, p_steps jsonb, p_status text,
  p_provider text, p_model text, p_usage jsonb) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant(); c uuid := p_conversation;
BEGIN
  IF t IS NULL OR app_user_id() IS NULL THEN
    RAISE EXCEPTION 'tenant tidak bisa diakses' USING ERRCODE = '42501';
  END IF;
  IF c IS NULL THEN
    INSERT INTO ai_conversations (tenant_id, user_id, title) VALUES (t, app_user_id(), left(btrim(regexp_replace(p_question, '\s+', ' ', 'g')), 120))
      RETURNING id INTO c;
  ELSIF NOT EXISTS (SELECT 1 FROM ai_conversations WHERE id = c AND tenant_id = t AND user_id = app_user_id()) THEN
    RAISE EXCEPTION 'percakapan tidak ditemukan' USING ERRCODE = 'P0002';
  ELSE
    UPDATE ai_conversations SET updated_at = now() WHERE id = c;
  END IF;
  INSERT INTO ai_messages (conversation_id, tenant_id, question, answer, steps, status, provider, model, usage)
    VALUES (c, t, p_question, coalesce(p_answer, ''), coalesce(p_steps, '[]'), p_status, p_provider, p_model, coalesce(p_usage, '{}'));
  -- Jejak audit: pertanyaan, tool yang dijalankan beserta parameternya, model, dan pemakaian token.
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'ai.ask', jsonb_build_object('conversation_id', c, 'question', left(p_question, 500), 'status', p_status,
      'provider', p_provider, 'model', p_model, 'usage', p_usage,
      'tools', (SELECT coalesce(jsonb_agg(jsonb_build_object('tool', s->'tool', 'input', s->'input')), '[]') FROM jsonb_array_elements(coalesce(p_steps, '[]')) s)));
  RETURN c;
END $$;

REVOKE ALL ON FUNCTION app_ai_used_today(uuid), app_set_ai_settings(boolean, text, text, text, bytea, text, boolean, integer),
  app_ai_begin(), app_ai_secret(), app_ai_save(uuid, text, text, jsonb, text, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_set_ai_settings(boolean, text, text, text, bytea, text, boolean, integer),
  app_ai_begin(), app_ai_secret(), app_ai_save(uuid, text, text, jsonb, text, text, text, jsonb) TO corevia_app;
