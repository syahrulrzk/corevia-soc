-- Sumber data per tenant. API key hanya disimpan sebagai HMAC-SHA-256.
CREATE TABLE integrations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  name text NOT NULL,
  source_type text NOT NULL CHECK (source_type IN ('generic','wazuh')),
  key_hash bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
ALTER TABLE integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE integrations FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON integrations TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON integrations FOR SELECT TO corevia_app USING (tenant_id = app_tenant_id());
-- ingest-api: hanya baris yang hash key-nya ia pegang.
CREATE POLICY by_key ON integrations FOR SELECT TO corevia_app USING (
  key_hash = decode(coalesce(current_setting('app.key_hash', true), ''), 'hex')
);
REVOKE INSERT, UPDATE, DELETE ON integrations FROM corevia_app;
