package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vbskycn/myssh-sync/internal/backup"
	"github.com/vbskycn/myssh-sync/internal/config"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/hub"
	"github.com/vbskycn/myssh-sync/internal/logger"
	"github.com/vbskycn/myssh-sync/internal/middleware"
	"github.com/vbskycn/myssh-sync/internal/ratelimit"
	"github.com/vbskycn/myssh-sync/internal/sysinfo"
	"github.com/vbskycn/myssh-sync/internal/version"
)

type Handler struct {
	cfg     *config.Config
	db      *db.DB
	hub     *hub.Hub
	auth        *middleware.Auth
	limiter     *ratelimit.Limiter
	regLimiter  *ratelimit.Limiter
	captcha     *CaptchaStore
	backups     *backup.Manager
	backupSched *backup.Scheduler
	sys         *sysinfo.Collector
	log         *logger.RotatingLogger

	totpMu      sync.Mutex
	pendingTOTP map[string]string // userID -> temporary unverified base32 secret
}

func New(
	cfg *config.Config,
	database *db.DB,
	eventHub *hub.Hub,
	authMw *middleware.Auth,
	limiter *ratelimit.Limiter,
	backupMgr *backup.Manager,
	backupSched *backup.Scheduler,
	sysCol *sysinfo.Collector,
	rotLog *logger.RotatingLogger,
) *Handler {
	return &Handler{
		cfg:         cfg,
		db:          database,
		hub:         eventHub,
		auth:        authMw,
		limiter:     limiter,
		regLimiter:  ratelimit.New(8, time.Hour, time.Hour),
		captcha:     NewCaptchaStore(),
		backups:     backupMgr,
		backupSched: backupSched,
		sys:         sysCol,
		log:         rotLog,
		pendingTOTP: make(map[string]string),
	}
}

func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"service":   "myssh-sync-server",
		"edition":   "community",
		"app_name":  version.AppName,
		"version":   version.Version,
		"auth_mode": "account-e2ee",
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func parsePagination(r *http.Request) (page, pageSize int) {
	page = 1
	pageSize = 20
	if p, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page"))); err == nil && p > 0 {
		page = p
	}
	if ps, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page_size"))); err == nil {
		switch ps {
		case 20, 50, 100:
			pageSize = ps
		}
	}
	return page, pageSize
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}
