-- Kelola anggota tenant dari aplikasi: undang, ubah role, cabut akses.
-- Role aplikasi tetap tanpa INSERT/UPDATE/DELETE langsung pada users/memberships; semua lewat fungsi
-- yang memeriksa izin (Platform Admin atau Tenant Admin tenant aktif) dan menulis audit.
-- Akun login (password) dibuat core-api di Keycloak; di sini hanya identitas dan keanggotaan.

CREATE FUNCTION app_require_member_manager() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_tenant_id();
BEGIN
  IF t IS NULL OR NOT app_can_manage_tenant(t) THEN
    RAISE EXCEPTION 'tidak berhak mengelola anggota tenant' USING ERRCODE = '42501';
  END IF;
  RETURN t;
END $$;

CREATE FUNCTION app_check_role(p_role text) RETURNS void
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF p_role IS NULL OR p_role NOT IN ('tenant_admin', 'soc_analyst', 'security_engineer', 'viewer') THEN
    RAISE EXCEPTION 'role tidak valid' USING ERRCODE = '23514';
  END IF;
END $$;

-- User COREVIA dengan email ini (null jika belum ada). Hanya untuk pengelola anggota.
CREATE FUNCTION app_member_lookup(p_email text) RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
BEGIN
  PERFORM app_require_member_manager();
  RETURN (SELECT id FROM users WHERE username = lower(btrim(p_email)));
END $$;

-- Tambahkan user yang sudah terdaftar ke tenant aktif.
CREATE FUNCTION app_add_member(p_user uuid, p_role text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_member_manager(); n text;
BEGIN
  PERFORM app_check_role(p_role);
  SELECT username INTO n FROM users WHERE id = p_user;
  IF n IS NULL THEN
    RAISE EXCEPTION 'user tidak ditemukan' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO memberships (tenant_id, user_id, role) VALUES (t, p_user, p_role);  -- sudah anggota -> 23505
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'member.add', jsonb_build_object('user_id', p_user, 'username', n, 'role', p_role));
END $$;

-- User baru (akun Keycloak sudah dibuat core-api dengan subject ini) langsung menjadi anggota tenant aktif.
CREATE FUNCTION app_create_member(p_subject text, p_email text, p_role text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_member_manager(); e text := lower(btrim(p_email)); new_id uuid;
BEGIN
  PERFORM app_check_role(p_role);
  IF e !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' OR char_length(e) > 254 THEN
    RAISE EXCEPTION 'email tidak valid' USING ERRCODE = '23514';
  END IF;
  IF p_subject !~ '^[0-9a-f-]{36}$' THEN
    RAISE EXCEPTION 'subject tidak valid' USING ERRCODE = '23514';
  END IF;
  INSERT INTO users (oidc_subject, username) VALUES (p_subject, e) RETURNING id INTO new_id;  -- duplikat -> 23505
  INSERT INTO memberships (tenant_id, user_id, role) VALUES (t, new_id, p_role);
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'user.invite', jsonb_build_object('user_id', new_id, 'username', e, 'role', p_role));
  RETURN new_id;
END $$;

-- Ubah role anggota. Tidak boleh mengubah diri sendiri (mencegah terkunci tanpa admin).
CREATE FUNCTION app_set_member_role(p_user uuid, p_role text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_member_manager(); old_role text; n text;
BEGIN
  PERFORM app_check_role(p_role);
  IF p_user = app_user_id() THEN
    RAISE EXCEPTION 'tidak bisa mengubah akses sendiri' USING ERRCODE = '42501';
  END IF;
  SELECT m.role, u.username INTO old_role, n FROM memberships m JOIN users u ON u.id = m.user_id
   WHERE m.tenant_id = t AND m.user_id = p_user FOR UPDATE OF m;
  IF old_role IS NULL THEN
    RAISE EXCEPTION 'bukan anggota tenant' USING ERRCODE = 'P0002';
  END IF;
  IF old_role IS DISTINCT FROM p_role THEN
    UPDATE memberships SET role = p_role WHERE tenant_id = t AND user_id = p_user;
    INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
      VALUES (t, app_user_id(), 'member.role', jsonb_build_object('user_id', p_user, 'username', n,
        'changes', jsonb_build_object('role', jsonb_build_array(old_role, p_role))));
  END IF;
END $$;

-- Cabut akses ke tenant aktif. Akun login tetap ada (bisa anggota tenant lain); insiden yang
-- ditugaskan ke user ini di tenant tersebut dilepas agar tidak menggantung.
CREATE FUNCTION app_remove_member(p_user uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid := app_require_member_manager(); old_role text; n text;
BEGIN
  IF p_user = app_user_id() THEN
    RAISE EXCEPTION 'tidak bisa mencabut akses sendiri' USING ERRCODE = '42501';
  END IF;
  DELETE FROM memberships m USING users u
   WHERE m.tenant_id = t AND m.user_id = p_user AND u.id = m.user_id
  RETURNING m.role, u.username INTO old_role, n;
  IF old_role IS NULL THEN
    RAISE EXCEPTION 'bukan anggota tenant' USING ERRCODE = 'P0002';
  END IF;
  UPDATE incidents SET assignee_id = NULL
   WHERE tenant_id = t AND assignee_id = p_user
     AND NOT EXISTS (SELECT 1 FROM users WHERE id = p_user AND is_platform_admin);
  INSERT INTO audit_log (tenant_id, actor_user_id, action, detail)
    VALUES (t, app_user_id(), 'member.remove', jsonb_build_object('user_id', p_user, 'username', n, 'role', old_role));
END $$;

REVOKE ALL ON FUNCTION app_require_member_manager(), app_check_role(text), app_member_lookup(text), app_add_member(uuid, text),
  app_create_member(text, text, text), app_set_member_role(uuid, text), app_remove_member(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_member_lookup(text), app_add_member(uuid, text),
  app_create_member(text, text, text), app_set_member_role(uuid, text), app_remove_member(uuid) TO corevia_app;
