package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/kcadmin"
)

// Anggota tenant. Izin (Platform Admin / Tenant Admin) dan audit ditegakkan fungsi PostgreSQL (migrasi 014);
// core-api hanya membuat akun login di Keycloak bila email belum dikenal.

type accounts interface {
	FindByEmail(ctx context.Context, email string) (string, error)
	Create(ctx context.Context, email, tempPassword string) (string, error)
	Delete(ctx context.Context, id string) error
}

var (
	emailPattern = regexp.MustCompile(`^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$`)
	roles        = map[string]bool{"tenant_admin": true, "soc_analyst": true, "security_engineer": true, "viewer": true}
)

type tenantMember struct {
	ID              string `json:"id"`
	Username        string `json:"username"`
	Role            string `json:"role"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
}

func (s *server) listMembers(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	members := []tenantMember{}
	var canManage bool
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.id, u.username, m.role, u.is_platform_admin
			FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = app_tenant_id() ORDER BY u.username`)
		if err != nil {
			return err
		}
		if members, err = pgx.CollectRows(rows, pgx.RowToStructByPos[tenantMember]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT app_can_manage_tenant(app_tenant_id())").Scan(&canManage)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"members": members, "can_manage": canManage, "can_invite": canManage && s.kc != nil})
}

func (s *server) addMember(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	var in struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if len(email) > 254 || !emailPattern.MatchString(email) {
		fail(w, invalid("email"))
		return
	}
	if !roles[in.Role] {
		fail(w, invalid("role"))
		return
	}
	tenantID := r.PathValue("tenant")

	// 1) Izin dicek dulu (app_member_lookup), sebelum menyentuh Keycloak. User yang sudah terdaftar cukup ditambahkan.
	var existing *string
	err := s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT app_member_lookup($1)", email).Scan(&existing); err != nil {
			return pgError(err)
		}
		if existing == nil {
			return nil
		}
		_, err := tx.Exec(ctx, "SELECT app_add_member($1, $2)", *existing, in.Role)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	if existing != nil {
		reply(w, http.StatusCreated, map[string]string{"user_id": *existing, "status": "added"})
		return
	}

	// 2) User baru: akun Keycloak (pakai yang sudah ada bila email itu sudah punya akun), lalu catat di database.
	if s.kc == nil {
		fail(w, apiError{http.StatusServiceUnavailable, "invite_disabled"})
		return
	}
	subject, err := s.kc.FindByEmail(ctx, email)
	if err != nil {
		log.Printf("undang: %v", err)
		fail(w, apiError{http.StatusBadGateway, "identity_unavailable"})
		return
	}
	status, password := "linked", ""
	if subject == "" {
		status, password = "created", kcadmin.TempPassword()
		if subject, err = s.kc.Create(ctx, email, password); err != nil {
			if errors.Is(err, kcadmin.ErrExists) {
				fail(w, apiError{http.StatusConflict, "conflict"})
				return
			}
			log.Printf("undang: %v", err)
			fail(w, apiError{http.StatusBadGateway, "identity_unavailable"})
			return
		}
	}
	var id string
	err = s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		return pgError(tx.QueryRow(ctx, "SELECT app_create_member($1, $2, $3)", subject, email, in.Role).Scan(&id))
	})
	if err != nil {
		if status == "created" { // jangan tinggalkan akun login tanpa identitas COREVIA
			if derr := s.kc.Delete(context.WithoutCancel(ctx), subject); derr != nil {
				log.Printf("undang: batalkan akun keycloak %s gagal: %v", subject, derr)
			}
		}
		fail(w, err)
		return
	}
	out := map[string]string{"user_id": id, "status": status}
	if password != "" {
		out["temporary_password"] = password // hanya sekali di respons ini; tidak dicatat di log maupun audit
	}
	reply(w, http.StatusCreated, out)
}

func (s *server) setMemberRole(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Role string `json:"role"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	target := r.PathValue("user")
	if !uuidPattern.MatchString(target) {
		fail(w, errNotFound)
		return
	}
	if !roles[in.Role] {
		fail(w, invalid("role"))
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_set_member_role($1, $2)", target, in.Role)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) removeMember(w http.ResponseWriter, r *http.Request, u user) {
	target := r.PathValue("user")
	if !uuidPattern.MatchString(target) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_remove_member($1)", target)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
