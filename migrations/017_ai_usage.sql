-- Pemakaian kuota AI hari ini (WIB) untuk tenant aktif. Percakapan bersifat pribadi (RLS),
-- jadi jumlah lintas user dibaca lewat fungsi ini, hanya angkanya.
CREATE FUNCTION app_ai_usage() RETURNS integer
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_current_tenant();
BEGIN
  IF t IS NULL THEN
    RAISE EXCEPTION 'tenant tidak bisa diakses' USING ERRCODE = '42501';
  END IF;
  RETURN app_ai_used_today(t);
END $$;
REVOKE ALL ON FUNCTION app_ai_usage() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_ai_usage() TO corevia_app;
