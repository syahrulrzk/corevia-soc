-- Identitas, tenant, dan audit. Dijalankan sebagai corevia_owner.
CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9-]{2,63}$'),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  oidc_subject text NOT NULL UNIQUE,   -- password ada di Keycloak, bukan di sini
  username text NOT NULL UNIQUE,
  is_platform_admin boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('tenant_admin','soc_analyst','security_engineer','viewer')),
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid REFERENCES tenants,
  actor_user_id uuid NOT NULL REFERENCES users,
  action text NOT NULL,
  detail jsonb NOT NULL DEFAULT '{}'
);

-- Konteks per transaksi, diisi server dengan set_config(..., true).
CREATE FUNCTION app_user_id() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

ALTER TABLE tenants     ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants     FORCE ROW LEVEL SECURITY;
ALTER TABLE users       ENABLE ROW LEVEL SECURITY;
ALTER TABLE users       FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_log   ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log   FORCE ROW LEVEL SECURITY;

CREATE POLICY owner_all ON tenants     TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON users       TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON memberships TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON audit_log   TO corevia_owner USING (true) WITH CHECK (true);

CREATE POLICY self ON users FOR SELECT TO corevia_app USING (
  id = app_user_id() OR oidc_subject = nullif(current_setting('app.subject', true), '')
);
CREATE POLICY own ON memberships FOR SELECT TO corevia_app USING (user_id = app_user_id());
CREATE POLICY allowed ON tenants FOR SELECT TO corevia_app USING (
  EXISTS (SELECT 1 FROM users u WHERE u.id = app_user_id() AND u.is_platform_admin)
  OR EXISTS (SELECT 1 FROM memberships m WHERE m.tenant_id = tenants.id AND m.user_id = app_user_id())
);

-- Tenant aktif hanya berlaku jika user memang berhak (RLS tenants yang memutuskan).
CREATE FUNCTION app_tenant_id() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT id FROM tenants WHERE id = nullif(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE POLICY tenant_read ON audit_log FOR SELECT TO corevia_app USING (tenant_id = app_tenant_id());
CREATE POLICY self_write ON audit_log FOR INSERT TO corevia_app WITH CHECK (
  actor_user_id = app_user_id() AND (tenant_id IS NULL OR tenant_id = app_tenant_id())
);

-- Least privilege: aplikasi hanya membaca identitas, dan audit hanya bisa ditambah.
REVOKE INSERT, UPDATE, DELETE ON tenants, users, memberships FROM corevia_app;
REVOKE UPDATE, DELETE ON audit_log FROM corevia_app;

INSERT INTO tenants (slug, name) VALUES ('demo-a', 'Tenant Demo A'), ('demo-b', 'Tenant Demo B');
