-- Retensi event per tenant (PRD §8, Phase 1: basic retention).
-- Hanya event di OpenSearch (index harian events-<tenant>-YYYY.MM.dd). Tier warm/cold dan archive: Phase 2.
ALTER TABLE tenants ADD COLUMN retention_days integer NOT NULL DEFAULT 30
  CHECK (retention_days IN (7, 14, 30, 60, 90, 180, 365));

-- Jejak penegakan retensi oleh worker (PRD §8 "Retention audit log").
CREATE TABLE retention_runs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
  retention_days integer NOT NULL,
  cutoff date NOT NULL,                          -- index bertanggal < cutoff dihapus
  deleted_indices text[] NOT NULL DEFAULT '{}',
  dry_run boolean NOT NULL DEFAULT false,
  error text
);
CREATE INDEX retention_runs_tenant_at ON retention_runs (tenant_id, at DESC);
ALTER TABLE retention_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_all ON retention_runs TO corevia_owner USING (true) WITH CHECK (true);
CREATE POLICY tenant_read ON retention_runs FOR SELECT TO corevia_app USING (tenant_id = app_tenant_id());
REVOKE INSERT, UPDATE, DELETE ON retention_runs FROM corevia_app;

-- Ubah retensi: hanya Platform Admin atau Tenant Admin tenant itu. Perubahan selalu masuk audit_log.
CREATE FUNCTION app_set_retention(p_tenant uuid, p_days integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE old_days integer;
BEGIN
  IF app_user_id() IS NULL OR NOT (
       app_is_platform_admin()
       OR EXISTS (SELECT 1 FROM memberships WHERE tenant_id = p_tenant AND user_id = app_user_id() AND role = 'tenant_admin')) THEN
    RAISE EXCEPTION 'tidak berhak mengubah retensi' USING ERRCODE = '42501';
  END IF;
  SELECT retention_days INTO old_days FROM tenants WHERE id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'tenant tidak ditemukan' USING ERRCODE = '42501';
  END IF;
  IF old_days IS DISTINCT FROM p_days THEN
    UPDATE tenants SET retention_days = p_days WHERE id = p_tenant;  -- CHECK menolak nilai di luar daftar
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (p_tenant, app_user_id(), 'tenant.retention.update', jsonb_build_object('changes', jsonb_build_object('retention_days', jsonb_build_array(old_days::text, p_days::text))));
  END IF;
  RETURN old_days;
END $$;

-- Untuk worker: daftar retensi semua tenant (hanya id dan jumlah hari).
-- Catatan: worker memakai role corevia_app yang sama dengan web. Role khusus worker belum ada.
CREATE FUNCTION app_retention_targets() RETURNS TABLE (tenant_id uuid, retention_days integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
$$ SELECT id, retention_days FROM tenants ORDER BY id $$;

CREATE FUNCTION app_record_retention_run(p_tenant uuid, p_days integer, p_cutoff date, p_deleted text[], p_dry_run boolean, p_error text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public AS
$$ INSERT INTO retention_runs (tenant_id, retention_days, cutoff, deleted_indices, dry_run, error)
   VALUES (p_tenant, p_days, p_cutoff, coalesce(p_deleted, '{}'), p_dry_run, left(p_error, 500)) $$;

REVOKE ALL ON FUNCTION app_set_retention(uuid, integer), app_retention_targets(),
  app_record_retention_run(uuid, integer, date, text[], boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_set_retention(uuid, integer), app_retention_targets(),
  app_record_retention_run(uuid, integer, date, text[], boolean, text) TO corevia_app;
