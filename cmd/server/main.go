package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vbskycn/myssh-sync/internal/backup"
	"github.com/vbskycn/myssh-sync/internal/config"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/handlers"
	"github.com/vbskycn/myssh-sync/internal/hub"
	"github.com/vbskycn/myssh-sync/internal/logger"
	"github.com/vbskycn/myssh-sync/internal/middleware"
	"github.com/vbskycn/myssh-sync/internal/ratelimit"
	"github.com/vbskycn/myssh-sync/internal/sysinfo"
	"github.com/vbskycn/myssh-sync/internal/version"
	"github.com/vbskycn/myssh-sync/internal/webui"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic("load config failed: " + err.Error())
	}

	rotLog, err := logger.New(cfg.LogPath, 10*1024*1024, 5, 1000)
	if err != nil {
		panic("init logger failed: " + err.Error())
	}
	defer rotLog.Close()

	rotLog.Info("启动 %s Sync Server v%s (data=%s)", version.AppName, version.Version, cfg.DataDir)

	database, err := db.Open(cfg.DBPath)
	if err != nil {
		rotLog.Error("打开 SQLite 失败: %v", err)
		os.Exit(1)
	}
	defer database.Close()

	created, adminUser, genPass, err := database.EnsureInitialAdmin(
		cfg.InitAdminUser,
		cfg.InitAdminPass,
		cfg.DefaultQuotaMB,
		cfg.MaxRevisionsPerUser,
	)
	if err != nil {
		rotLog.Error("初始化管理员账号失败: %v", err)
		os.Exit(1)
	}
	if created {
		if genPass != "" {
			rotLog.Warn("首次启动已自动创建管理员账号: username=%s initial_password=%s （请登录后尽快修改密码）", adminUser, genPass)
		} else {
			rotLog.Info("首次启动已按环境变量创建管理员账号: username=%s", adminUser)
		}
	}

	eventHub := hub.New()
	authMw := middleware.NewAuth(cfg.ServerSecret, database, cfg.TrustProxy)
	limiter := ratelimit.New(8, 10*time.Minute, 10*time.Minute)
	backupMgr := backup.NewManager(cfg.DataDir, cfg.BackupDir, cfg.MaxBackups, database, func(newSecret []byte) {
		authMw.UpdateSecret(newSecret)
	})
	backupSched := backup.NewScheduler(backupMgr, database, rotLog)
	schedCtx, schedCancel := context.WithCancel(context.Background())
	defer schedCancel()
	backupSched.Start(schedCtx)

	sysCol := sysinfo.NewCollector(cfg.DataDir)

	h := handlers.New(cfg, database, eventHub, authMw, limiter, backupMgr, backupSched, sysCol, rotLog)
	mux := buildRouter(h, authMw)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           corsAndSecurityHeaders(mux, cfg.CORSAllowedOrigins),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		rotLog.Info("同步服务与 Web 管理台监听于 http://0.0.0.0:%s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			rotLog.Error("HTTP 服务异常退出: %v", err)
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	rotLog.Info("收到退出信号 %v，开始优雅关闭...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		rotLog.Error("优雅关闭超时: %v", err)
	}
	rotLog.Info("服务已安全退出")
}

func buildRouter(h *handlers.Handler, auth *middleware.Auth) *http.ServeMux {
	mux := http.NewServeMux()

	// 健康检查
	mux.HandleFunc("GET /health", h.Health)

	// 账号认证与个人安全
	mux.HandleFunc("GET /api/v1/auth/registration-policy", h.PublicRegistrationPolicy)
	mux.HandleFunc("GET /api/v1/auth/captcha", h.GetCaptcha)
	mux.HandleFunc("POST /api/v1/auth/register", h.Register)
	mux.HandleFunc("POST /api/v1/auth/prelogin", h.Prelogin)
	mux.HandleFunc("POST /api/v1/auth/login", h.Login)
	mux.HandleFunc("POST /api/v1/auth/refresh", h.Refresh)
	mux.HandleFunc("POST /api/v1/auth/logout", h.Logout)
	mux.HandleFunc("GET /api/v1/auth/me", auth.RequireAuth(h.Me))
	mux.HandleFunc("POST /api/v1/auth/change-password", auth.RequireAuth(h.ChangePassword))
	mux.HandleFunc("POST /api/v1/auth/2fa/setup", auth.RequireAuth(h.Setup2FA))
	mux.HandleFunc("POST /api/v1/auth/2fa/enable", auth.RequireAuth(h.Enable2FA))
	mux.HandleFunc("POST /api/v1/auth/2fa/disable", auth.RequireAuth(h.Disable2FA))

	// 多账号隔离同步与设备管理
	mux.HandleFunc("GET /api/v1/sync/status", auth.RequireAuth(h.SyncStatus))
	mux.HandleFunc("GET /api/v1/sync/bundle", auth.RequireAuth(h.GetBundle))
	mux.HandleFunc("POST /api/v1/sync/bundle", auth.RequireAuth(h.PostBundle))
	mux.HandleFunc("GET /api/v1/sync/revisions", auth.RequireAuth(h.ListRevisions))
	mux.HandleFunc("GET /api/v1/sync/devices", auth.RequireAuth(h.MyDevices))
	mux.HandleFunc("DELETE /api/v1/sync/devices/{id}", auth.RequireAuth(h.RevokeMyDevice))
	mux.HandleFunc("POST /api/v1/sync/ws-ticket", auth.RequireAuth(h.IssueWSTicket))
	mux.HandleFunc("GET /api/v1/sync/ws", h.HandleWS)

	// 管理员后台接口
	mux.HandleFunc("GET /api/v1/admin/overview", auth.RequireAdmin(h.AdminOverview))
	mux.HandleFunc("GET /api/v1/admin/users", auth.RequireAdmin(h.AdminListUsers))
	mux.HandleFunc("POST /api/v1/admin/users", auth.RequireAdmin(h.AdminCreateUser))
	mux.HandleFunc("POST /api/v1/admin/users/batch", auth.RequireAdmin(h.AdminBatchUsers))
	mux.HandleFunc("PUT /api/v1/admin/users/{id}", auth.RequireAdmin(h.AdminUpdateUser))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/reset-password", auth.RequireAdmin(h.AdminResetUserPassword))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/purge-revisions", auth.RequireAdmin(h.AdminPurgeUserRevisions))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/kick", auth.RequireAdmin(h.AdminKickUser))
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}", auth.RequireAdmin(h.AdminDeleteUser))
	mux.HandleFunc("GET /api/v1/admin/registration", auth.RequireAdmin(h.AdminGetRegistration))
	mux.HandleFunc("PUT /api/v1/admin/registration", auth.RequireAdmin(h.AdminUpdateRegistration))
	mux.HandleFunc("GET /api/v1/admin/invites", auth.RequireAdmin(h.AdminListInvites))
	mux.HandleFunc("POST /api/v1/admin/invites", auth.RequireAdmin(h.AdminCreateInvite))
	mux.HandleFunc("DELETE /api/v1/admin/invites/{code}", auth.RequireAdmin(h.AdminDeleteInvite))
	mux.HandleFunc("GET /api/v1/admin/devices", auth.RequireAdmin(h.AdminListDevices))
	mux.HandleFunc("DELETE /api/v1/admin/devices/{userID}/{deviceID}", auth.RequireAdmin(h.AdminRevokeDevice))
	mux.HandleFunc("GET /api/v1/admin/audit-logs", auth.RequireAdmin(h.AdminAuditLogs))
	mux.HandleFunc("GET /api/v1/admin/logs", auth.RequireAdmin(h.AdminSystemLogs))
	mux.HandleFunc("GET /api/v1/admin/backups", auth.RequireAdmin(h.AdminListBackups))
	mux.HandleFunc("POST /api/v1/admin/backups", auth.RequireAdmin(h.AdminCreateBackup))
	mux.HandleFunc("GET /api/v1/admin/backups/schedule", auth.RequireAdmin(h.AdminGetBackupSchedule))
	mux.HandleFunc("PUT /api/v1/admin/backups/schedule", auth.RequireAdmin(h.AdminUpdateBackupSchedule))
	mux.HandleFunc("GET /api/v1/admin/backups/{name}/download", auth.RequireAdmin(h.AdminDownloadBackup))
	mux.HandleFunc("POST /api/v1/admin/backups/{name}/restore", auth.RequireAdmin(h.AdminRestoreBackup))
	mux.HandleFunc("POST /api/v1/admin/backups/upload-restore", auth.RequireAdmin(h.AdminUploadRestoreBackup))
	mux.HandleFunc("DELETE /api/v1/admin/backups/{name}", auth.RequireAdmin(h.AdminDeleteBackup))

	// 嵌入式 Web 管理台与用户自助页
	mux.Handle("/", webui.Handler())
	return mux
}

func isAllowedOrigin(origin string, reqHost string, allowList []string) bool {
	trimmed := strings.TrimRight(strings.TrimSpace(origin), "/")
	if trimmed == "" {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return false
	}
	// 同源请求始终放行（Web 管理台）
	if reqHost != "" && strings.EqualFold(parsed.Host, reqHost) {
		return true
	}
	for _, allowed := range allowList {
		if strings.EqualFold(trimmed, strings.TrimRight(strings.TrimSpace(allowed), "/")) {
			return true
		}
	}
	return false
}

func corsAndSecurityHeaders(next http.Handler, allowList []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")

		origin := r.Header.Get("Origin")
		if origin != "" {
			if isAllowedOrigin(origin, r.Host, allowList) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			} else if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
