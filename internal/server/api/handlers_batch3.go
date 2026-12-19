package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
)

// ==================== PACKAGES / UPDATES ====================

func (s *Server) handleHostListPackages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := hostsys.ListPackages(q.Get("mode"), q.Get("q"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleHostPackageAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Package string `json:"package"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Action = strings.TrimSpace(req.Action)
	req.Package = strings.TrimSpace(req.Package)
	if req.Action == "remove" || req.Action == "upgrade_all" {
		if !auth.RequireConfirm(w, r) {
			return
		}
	}
	if err := hostsys.ValidatePackageAction(req.Action, req.Package); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}

	title := fmt.Sprintf("软件包 %s", req.Action)
	if req.Package != "" {
		title = fmt.Sprintf("软件包 %s: %s", req.Action, req.Package)
	}
	nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
	if nodeID == "" {
		nodeID = "local"
	}
	tsk := s.taskMgr.StartAsyncStreamContext(nodeID, "cve_fix", title, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return hostsys.RunPackageAction(req.Action, req.Package, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

// ==================== LINUX USERS & GROUPS ====================

func (s *Server) handleHostListUsers(w http.ResponseWriter, r *http.Request) {
	ov, err := hostsys.ListUsers(s.st)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, ov, "ok")
}

func (s *Server) handleHostCreateUser(w http.ResponseWriter, r *http.Request) {
	var req hostsys.CreateUserReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := hostsys.CreateUser(s.st, req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleHostUpdateUser(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	var req hostsys.UpdateUserReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := hostsys.UpdateUser(s.st, username, req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleHostDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	username := r.PathValue("username")
	removeHome := r.URL.Query().Get("remove_home") == "1"
	if err := hostsys.DeleteUser(s.st, username, removeHome); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== LOG CENTER (/var/log) ====================

func (s *Server) handleHostListLogs(w http.ResponseWriter, r *http.Request) {
	list, err := hostsys.ListLogFiles(s.st)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleHostReadLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	lines, _ := strconv.Atoi(strings.TrimSpace(q.Get("lines")))
	content, err := hostsys.ReadLogFile(s.st, q.Get("path"), lines, q.Get("grep"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{
		"path":    q.Get("path"),
		"content": content,
	}, "ok")
}
