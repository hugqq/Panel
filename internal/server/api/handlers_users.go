package api

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"panel/internal/auth"
	"panel/internal/store"
)

var reUsername = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,32}$`)

func validatePasswordMsg(pw string) string {
	if strings.TrimSpace(pw) == "" {
		return "password cannot be empty or whitespace"
	}
	if len(pw) < 6 {
		return "password must be at least 6 chars"
	}
	if len(pw) > 128 {
		return "password must be at most 128 chars"
	}
	return ""
}

func parseStrictRole(raw string) (string, bool) {
	r := strings.ToLower(strings.TrimSpace(raw))
	switch r {
	case "admin", "viewer":
		return r, true
	default:
		return "", false
	}
}

type userSummary struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	TOTPEnabled bool   `json:"totp_enabled"`
	LastLoginAt int64  `json:"last_login_at"`
	LastLoginIP string `json:"last_login_ip"`
	CreatedAt   int64  `json:"created_at"`
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	p, ok := auth.GetPrincipal(r)
	if !ok || !p.IsAdmin() {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "admin role required")
		return false
	}
	return true
}

func (s *Server) adminCountExcluding(excludeID string) (int, error) {
	var cnt int
	err := s.st.DB.QueryRow(
		`SELECT COUNT(1) FROM users WHERE COALESCE(NULLIF(role,''), 'admin') = 'admin' AND id != ?`,
		excludeID,
	).Scan(&cnt)
	return cnt, err
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rows, err := s.st.DB.Query(`SELECT id, username, COALESCE(NULLIF(role,''), 'admin'), totp_enabled, last_login_at, last_login_ip, created_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	out := make([]userSummary, 0)
	for rows.Next() {
		var u userSummary
		var totp int
		if rows.Scan(&u.ID, &u.Username, &u.Role, &totp, &u.LastLoginAt, &u.LastLoginIP, &u.CreatedAt) == nil {
			u.Role = auth.NormalizeRole(u.Role)
			u.TOTPEnabled = totp == 1
			out = append(out, u)
		}
	}
	auth.WriteJSON(w, 200, 0, out, "ok")
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uname := strings.TrimSpace(req.Username)
	if !reUsername.MatchString(uname) {
		auth.WriteJSON(w, 400, 40001, nil, "username must be 2-32 chars of a-zA-Z0-9._-")
		return
	}
	if msg := validatePasswordMsg(req.Password); msg != "" {
		auth.WriteJSON(w, 400, 40001, nil, msg)
		return
	}
	role := "viewer"
	if strings.TrimSpace(req.Role) != "" {
		parsedRole, ok := parseStrictRole(req.Role)
		if !ok {
			auth.WriteJSON(w, 400, 40001, nil, "role must be admin or viewer")
			return
		}
		role = parsedRole
	}
	id := newID("usr")
	now := time.Now().Unix()
	_, err := s.st.DB.Exec(
		`INSERT INTO users(id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, uname, store.HashPassword(req.Password), role, now, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			auth.WriteJSON(w, 409, 40901, nil, "username already exists")
			return
		}
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, userSummary{
		ID:        id,
		Username:  uname,
		Role:      role,
		CreatedAt: now,
	}, "ok")
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	targetID := strings.TrimSpace(r.PathValue("id"))
	if targetID == "" {
		auth.WriteJSON(w, 400, 40001, nil, "user id required")
		return
	}
	var req struct {
		Role     string `json:"role"`
		Password string `json:"password"`
		Reset2FA bool   `json:"reset_2fa"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	var curRole string
	if err := s.st.DB.QueryRow(`SELECT COALESCE(NULLIF(role,''), 'admin') FROM users WHERE id=?`, targetID).Scan(&curRole); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "user not found")
		return
	}
	now := time.Now().Unix()
	newRole := auth.NormalizeRole(curRole)
	if strings.TrimSpace(req.Role) != "" {
		parsedRole, ok := parseStrictRole(req.Role)
		if !ok {
			auth.WriteJSON(w, 400, 40001, nil, "role must be admin or viewer")
			return
		}
		newRole = parsedRole
		if auth.NormalizeRole(curRole) == "admin" && newRole != "admin" {
			others, _ := s.adminCountExcluding(targetID)
			if others == 0 {
				auth.WriteJSON(w, 400, 40001, nil, "cannot demote the last admin user")
				return
			}
		}
	}
	if req.Password != "" {
		if msg := validatePasswordMsg(req.Password); msg != "" {
			auth.WriteJSON(w, 400, 40001, nil, msg)
			return
		}
	}
	p, _ := auth.GetPrincipal(r)
	if (req.Password != "" && p != nil && p.UserID != targetID) || req.Reset2FA {
		if !auth.RequireConfirm(w, r) {
			return
		}
	}
	if strings.TrimSpace(req.Role) != "" {
		if _, err := s.st.DB.Exec(`UPDATE users SET role=?, updated_at=? WHERE id=?`, newRole, now, targetID); err != nil {
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		if auth.NormalizeRole(curRole) == "admin" && newRole != "admin" {
			_, _ = s.st.DB.Exec(`DELETE FROM sessions WHERE user_id=?`, targetID)
			_, _ = s.st.DB.Exec(`DELETE FROM api_tokens WHERE user_id=?`, targetID)
		}
	}
	if req.Password != "" {
		if _, err := s.st.DB.Exec(`UPDATE users SET password_hash=?, updated_at=? WHERE id=?`, store.HashPassword(req.Password), now, targetID); err != nil {
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		_, _ = s.st.DB.Exec(`DELETE FROM sessions WHERE user_id=?`, targetID)
	}
	if req.Reset2FA {
		if _, err := s.st.DB.Exec(`UPDATE users SET totp_enabled=0, totp_secret_enc='', totp_pending_secret_enc='', totp_recovery_codes_json='[]', totp_last_step=0, updated_at=? WHERE id=?`, now, targetID); err != nil {
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": targetID, "role": newRole}, "ok")
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	p, _ := auth.GetPrincipal(r)
	targetID := strings.TrimSpace(r.PathValue("id"))
	if targetID == "" {
		auth.WriteJSON(w, 400, 40001, nil, "user id required")
		return
	}
	if p != nil && p.UserID == targetID {
		auth.WriteJSON(w, 400, 40001, nil, "cannot delete currently signed-in user")
		return
	}
	var curRole string
	if err := s.st.DB.QueryRow(`SELECT COALESCE(NULLIF(role,''), 'admin') FROM users WHERE id=?`, targetID).Scan(&curRole); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "user not found")
		return
	}
	if auth.NormalizeRole(curRole) == "admin" {
		others, _ := s.adminCountExcluding(targetID)
		if others == 0 {
			auth.WriteJSON(w, 400, 40001, nil, "cannot delete the last admin user")
			return
		}
	}
	if !auth.RequireConfirm(w, r) {
		return
	}
	if _, err := s.st.DB.Exec(`DELETE FROM users WHERE id=?`, targetID); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
