package api

import (
	"context"
	"fmt"
	"net/http"
	"runtime"

	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/auth"
)

// ==================== TOOLS (qBittorrent & Vertex) ====================

func (s *Server) handleToolsCatalog(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.tm.Catalog(), "ok")
}

func (s *Server) handleToolsStatus(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.tm.Status(), "ok")
}

func (s *Server) handleToolQBInstall(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.QBInstallOpts
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if _, err := toolsmgr.ValidateQBInstall(&req, runtime.GOARCH); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "部署 qBittorrent "+req.QBVersion, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.InstallQB(req, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qb_install", req.QBVersion+"/"+req.LTVersion, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolQBAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if err := s.tm.ActionQB(action); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qb_"+action, "qbittorrent-nox", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleToolQBUninstall(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		PurgeData bool `json:"purge_data"`
	}
	_ = decodeBody(r, &req)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "卸载 qBittorrent", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.UninstallQB(req.PurgeData, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qb_uninstall", fmt.Sprintf("purge=%v", req.PurgeData), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolQBLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.tm.LogsQB()
	if err != nil && logs == "" {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": logs}, "ok")
}

func (s *Server) handleToolQBPassword(w http.ResponseWriter, r *http.Request) {
	pw, err := s.tm.RevealQBPassword()
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "security", "local", "tools", "qb_reveal_password", "qbittorrent", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]string{"password": pw}, "ok")
}

func (s *Server) handleToolVertexInstall(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.VertexInstallOpts
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateVertexInstall(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.PurgeData && !auth.RequireConfirm(w, r) {
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "部署 Vertex", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.InstallVertex(req, appendLog)
	})
	uid, uname := s.actor(r)
	auditTarget := req.ContainerName
	if req.PurgeData {
		auditTarget += " (purge_data=true)"
	}
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "vertex_install", auditTarget, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolVertexAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if err := s.tm.ActionVertex(action); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "vertex_"+action, "vertex", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleToolVertexUninstall(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		PurgeData bool `json:"purge_data"`
	}
	_ = decodeBody(r, &req)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "卸载 Vertex", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.UninstallVertex(req.PurgeData, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "vertex_uninstall", fmt.Sprintf("purge=%v", req.PurgeData), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolVertexLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.tm.LogsVertex()
	if err != nil && logs == "" {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": logs}, "ok")
}

func (s *Server) handleToolVertexPassword(w http.ResponseWriter, r *http.Request) {
	pw, err := s.tm.RevealVertexPassword()
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "security", "local", "tools", "vertex_reveal_password", "vertex", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]string{"password": pw}, "ok")
}

func (s *Server) handleToolStackInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InstallQB     bool                       `json:"install_qb"`
		InstallVertex bool                       `json:"install_vertex"`
		QB            toolsmgr.QBInstallOpts     `json:"qb"`
		Vertex        toolsmgr.VertexInstallOpts `json:"vertex"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if !req.InstallQB && !req.InstallVertex {
		auth.WriteJSON(w, 400, 40001, nil, "at least one tool must be selected")
		return
	}
	if req.InstallQB {
		if _, err := toolsmgr.ValidateQBInstall(&req.QB, runtime.GOARCH); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, "qBittorrent: "+err.Error())
			return
		}
	}
	if req.InstallVertex {
		if err := toolsmgr.ValidateVertexInstall(&req.Vertex); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, "Vertex: "+err.Error())
			return
		}
		if req.Vertex.PurgeData && !auth.RequireConfirm(w, r) {
			return
		}
	}

	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "一键组合部署 PT 工具", func(ctx context.Context, appendLog func(string)) error {
		if req.InstallQB {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.tm.InstallQB(req.QB, appendLog); err != nil {
				return err
			}
		}
		if req.InstallVertex {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.tm.InstallVertex(req.Vertex, appendLog); err != nil {
				return err
			}
		}
		return nil
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "stack_install", fmt.Sprintf("qb=%v,vertex=%v", req.InstallQB, req.InstallVertex), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

// ==================== TOOLS (Emby + 115 QMediaSync) ====================

func (s *Server) handleToolEmbyInstall(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.EmbyInstallOpts
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateEmbyInstall(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if (req.PurgeData || req.PurgeMedia) && !auth.RequireConfirm(w, r) {
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "部署 Emby ("+req.ContainerName+")", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.InstallEmby(req, appendLog)
	})
	uid, uname := s.actor(r)
	auditTarget := req.ContainerName
	if req.PurgeData || req.PurgeMedia {
		auditTarget = fmt.Sprintf("%s (purge_data=%v,purge_media=%v)", req.ContainerName, req.PurgeData, req.PurgeMedia)
	}
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "emby_install", auditTarget, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolEmbyAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if err := s.tm.ActionEmby(action); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "emby_"+action, "emby", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleToolEmbyUninstall(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		PurgeData  bool `json:"purge_data"`
		PurgeMedia bool `json:"purge_media"`
	}
	_ = decodeBody(r, &req)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "卸载 Emby", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.UninstallEmby(req.PurgeData, req.PurgeMedia, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "emby_uninstall", fmt.Sprintf("purge_data=%v,purge_media=%v", req.PurgeData, req.PurgeMedia), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolEmbyLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.tm.LogsEmby()
	if err != nil && logs == "" {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": logs}, "ok")
}

func (s *Server) handleToolQMSInstall(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.QMediaSyncInstallOpts
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateQMediaSyncInstall(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if (req.PurgeData || req.PurgeMedia) && !auth.RequireConfirm(w, r) {
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "部署 QMediaSync ("+req.ContainerName+")", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.InstallQMediaSync(req, appendLog)
	})
	uid, uname := s.actor(r)
	auditTarget := req.ContainerName
	if req.PurgeData || req.PurgeMedia {
		auditTarget = fmt.Sprintf("%s (purge_data=%v,purge_media=%v)", req.ContainerName, req.PurgeData, req.PurgeMedia)
	}
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qmediasync_install", auditTarget, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolQMSAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if err := s.tm.ActionQMediaSync(action); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qmediasync_"+action, "qmediasync", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleToolQMSUninstall(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		PurgeData  bool `json:"purge_data"`
		PurgeMedia bool `json:"purge_media"`
	}
	_ = decodeBody(r, &req)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "卸载 QMediaSync", func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.UninstallQMediaSync(req.PurgeData, req.PurgeMedia, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "qmediasync_uninstall", fmt.Sprintf("purge_data=%v,purge_media=%v", req.PurgeData, req.PurgeMedia), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolQMSLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.tm.LogsQMediaSync()
	if err != nil && logs == "" {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": logs}, "ok")
}

func (s *Server) handleToolEmbyStackInstall(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.EmbyStackInstallOpts
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateEmbyStackInstall(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	needsConfirm := (req.InstallEmby && (req.Emby.PurgeData || req.Emby.PurgeMedia)) ||
		(req.InstallQMediaSync && (req.QMediaSync.PurgeData || req.QMediaSync.PurgeMedia))
	if needsConfirm && !auth.RequireConfirm(w, r) {
		return
	}
	// Avoid double-purging the shared media directory when both components are reinstalled together.
	if req.InstallEmby && req.InstallQMediaSync && req.Emby.PurgeMedia && req.QMediaSync.PurgeMedia && req.Emby.MediaDir == req.QMediaSync.MediaDir {
		req.QMediaSync.PurgeMedia = false
	}

	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "一键部署 Emby + 115 直连", func(ctx context.Context, appendLog func(string)) error {
		if req.InstallEmby {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.tm.InstallEmby(req.Emby, appendLog); err != nil {
				return err
			}
		}
		if req.InstallQMediaSync {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.tm.InstallQMediaSync(req.QMediaSync, appendLog); err != nil {
				return err
			}
		}
		if req.InstallEmby && req.InstallQMediaSync {
			appendLog(fmt.Sprintf(
				"\n=== Emby + 115 Direct Summary ===\nInternal Emby URL: http://%s:8096\nShared Media Dir: %s (mounted as /media in both containers)\nQMediaSync WebUI: :%d (default admin / admin123) | 302 Proxy: :%d\n",
				req.Emby.ContainerName, req.Emby.MediaDir, req.QMediaSync.WebPort, req.QMediaSync.ProxyPort,
			))
		}
		return nil
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "emby_stack_install", fmt.Sprintf("emby=%v,qmediasync=%v", req.InstallEmby, req.InstallQMediaSync), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToolDiag(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.DiagRequest
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if _, err := toolsmgr.ValidateDiagTarget(req.Target); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	res := toolsmgr.RunDiag(r.Context(), req)
	auth.WriteJSON(w, 200, 0, res, "ok")
}
