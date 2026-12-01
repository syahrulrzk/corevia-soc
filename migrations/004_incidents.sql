-- Incident management. Viewer hanya membaca; role lain dan Platform Admin boleh menulis.

-- Tenant aktif yang sah untuk user (tanpa RLS agar tidak rekursif).
CREATE FUNCTION app_current_tenant() RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT x.t FROM (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid AS t) x
   WHERE x.t IS NOT NULL AND (app_is_platform_admin()
     OR EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = app_user_id() AND m.tenant_id = x.t))
$$;
CREATE FUNCTION app_can_write() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT app_is_platform_admin() OR EXISTS (
    SELECT 1 FROM memberships m WHERE m.user_id = app_user_id() AND m.tenant_id = app_current_tenant()
       AND m.role IN ('tenant_admin', 'soc_analyst', 'security_engineer'))
$$;
REVOKE ALL ON FUNCTION app_current_tenant(), app_can_write() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_current_tenant(), app_can_write() TO corevia_app;

-- Anggota tenant aktif saling terlihat (untuk daftar assignee).
CREATE POLICY tenant_members ON memberships FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_members ON users FOR SELECT TO corevia_app USING (
  EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = users.id AND m.tenant_id = app_current_tenant()));

CREATE TABLE incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  number int NOT NULL,
  title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 200),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 5000),
  severity text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  status text NOT NULL DEFAULT 'new' CHECK (status IN ('new','open','investigating','resolved','closed')),
  assignee_id uuid REFERENCES users,
  created_by uuid NOT NULL REFERENCES users,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, number),
  UNIQUE (id, tenant_id)
);
CREATE INDEX incidents_tenant_status ON incidents (tenant_id, status, updated_at DESC);

CREATE TABLE incident_events (
  incident_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  event_id text NOT NULL CHECK (event_id ~ '^[0-9a-f]{64}$'),
  added_by uuid NOT NULL REFERENCES users,
  added_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (incident_id, event_id),
  FOREIGN KEY (incident_id, tenant_id) REFERENCES incidents (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE incident_notes (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  incident_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  author_id uuid NOT NULL REFERENCES users,
  body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 5000),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (incident_id, tenant_id) REFERENCES incidents (id, tenant_id) ON DELETE CASCADE
);

-- Nomor per tenant, assignee wajib anggota (bukan viewer) atau Platform Admin.
CREATE FUNCTION incidents_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    PERFORM pg_advisory_xact_lock(hashtext('incident:' || NEW.tenant_id::text));
    NEW.number := coalesce((SELECT max(number) FROM incidents WHERE tenant_id = NEW.tenant_id), 0) + 1;
    NEW.created_at := now();
  END IF;
  IF NEW.assignee_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM users u WHERE u.id = NEW.assignee_id AND (u.is_platform_admin OR EXISTS (
      SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.tenant_id = NEW.tenant_id AND m.role <> 'viewer'))) THEN
    RAISE EXCEPTION 'assignee bukan anggota tenant' USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END $$;
CREATE TRIGGER incidents_guard BEFORE INSERT OR UPDATE ON incidents FOR EACH ROW EXECUTE FUNCTION incidents_guard();

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;       ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
ALTER TABLE incident_events ENABLE ROW LEVEL SECURITY; ALTER TABLE incident_events FORCE ROW LEVEL SECURITY;
ALTER TABLE incident_notes ENABLE ROW LEVEL SECURITY;  ALTER TABLE incident_notes FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON incidents       TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON incident_events TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY owner_all ON incident_notes  TO corevia_owner USING (true) WITH CHECK (true);

CREATE POLICY tenant_read ON incidents FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_insert ON incidents FOR INSERT TO corevia_app
  WITH CHECK (tenant_id = app_current_tenant() AND app_can_write() AND created_by = app_user_id());
CREATE POLICY tenant_update ON incidents FOR UPDATE TO corevia_app
  USING (tenant_id = app_current_tenant() AND app_can_write()) WITH CHECK (tenant_id = app_current_tenant());

CREATE POLICY tenant_read ON incident_events FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_insert ON incident_events FOR INSERT TO corevia_app
  WITH CHECK (tenant_id = app_current_tenant() AND app_can_write() AND added_by = app_user_id());
CREATE POLICY tenant_read ON incident_notes FOR SELECT TO corevia_app USING (tenant_id = app_current_tenant());
CREATE POLICY tenant_insert ON incident_notes FOR INSERT TO corevia_app
  WITH CHECK (tenant_id = app_current_tenant() AND app_can_write() AND author_id = app_user_id());

-- Tidak ada DELETE; UPDATE hanya kolom yang boleh diubah.
REVOKE UPDATE, DELETE ON incidents, incident_events, incident_notes FROM corevia_app;
GRANT UPDATE (title, description, severity, status, assignee_id) ON incidents TO corevia_app;
