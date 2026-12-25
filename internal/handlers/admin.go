package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vbskycn/myssh-sync/internal/crypto"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/middleware"
	"github.com/vbskycn/myssh-sync/internal/version"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)

func (h *Handler) AdminOverview(w http.ResponseWriter, r *http.Request) {
	stats, err := h.db.GetOverviewStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询统计数据失败")
		return
	}
	hw := h.sys.Collect()
	logs, _, _ := h.db.ListAuditLogs("", "", "", 1, 10)
	backups, _ := h.backups.List()

	writeJSON(w, http.StatusOK, map[string]any{
		"app_name":           version.AppName,
		"app_version":        version.Version,
		"hardware":           hw,
		"stats":              stats,
		"active_ws_clients":  h.hub.ActiveConnections(),
		"backup_count":       len(backups),
		"recent_audit_logs":  logs,
	})
}

func (h *Handler) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	page, pageSize := parsePagination(r)
	q := r.URL.Query()
	users, total, err := h.db.ListUsersAdvanced(db.ListUsersFilter{
		Search:   strings.TrimSpace(q.Get("q")),
		Role:     strings.TrimSpace(q.Get("role")),
		Status:   strings.TrimSpace(q.Get("status")),
		Sort:     strings.TrimSpace(q.Get("sort")),
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取用户列表失败")
		return
	}
	policy := h.db.GetRegistrationPolicy()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":               users,
		"total":               total,
		"page":                page,
		"page_size":           pageSize,
		"registration_policy": policy,
	})
}

type adminCreateUserRequest struct {
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	Role           string `json:"role"`
	ClientSalt     string `json:"client_salt"`
	KDFIterations  int    `json:"kdf_iterations"`
	AuthKey        string `json:"auth_key"`
	ConfirmAuthKey string `json:"confirm_auth_key"`
	QuotaMB        int64  `json:"quota_mb"`
	MaxRevisions   int    `json:"max_revisions"`
}

func (h *Handler) AdminCreateUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req adminCreateUserRequest
	if err := decodeJSON(w, r, 32*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	username := strings.TrimSpace(req.Username)
	if !usernamePattern.MatchString(username) {
		writeError(w, http.StatusBadRequest, "用户名需为 2~32 位字母/数字/._-，且以字母或数字开头")
		return
	}
	if req.ClientSalt == "" || req.AuthKey == "" || req.ConfirmAuthKey == "" {
		writeError(w, http.StatusBadRequest, "请填写初始密码并完成二次确认")
		return
	}
	if req.AuthKey != req.ConfirmAuthKey {
		writeError(w, http.StatusBadRequest, "两次输入的初始密码不一致")
		return
	}

	hash, err := crypto.HashAuthKey(req.AuthKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码哈希计算失败")
		return
	}
	quota := req.QuotaMB
	if quota <= 0 {
		quota = h.cfg.DefaultQuotaMB
	}
	maxRev := req.MaxRevisions
	if maxRev <= 0 {
		maxRev = h.cfg.MaxRevisionsPerUser
	}
	u, err := h.db.CreateUser(username, req.DisplayName, req.Role, req.ClientSalt, req.KDFIterations, hash, quota, maxRev)
	if errors.Is(err, db.ErrAlreadyExists) {
		writeError(w, http.StatusConflict, "该用户名已存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建用户失败")
		return
	}

	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_create_user", u.Username, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("role=%s quota=%dMB", u.Role, u.QuotaMB))
	h.log.Info("管理员新建账号: admin=%s created=%s role=%s", claims.Username, u.Username, u.Role)
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

type adminUpdateUserRequest struct {
	DisplayName  string `json:"display_name"`
	Role         string `json:"role"`
	Status       string `json:"status"`
	QuotaMB      int64  `json:"quota_mb"`
	MaxRevisions int    `json:"max_revisions"`
}

func (h *Handler) AdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	var req adminUpdateUserRequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	target, err := h.db.GetUserByID(id)
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取用户失败")
		return
	}

	// 保护最后一个活跃管理员不被禁用或降权
	if target.Role == "admin" && target.Status == "active" && (req.Role != "admin" || req.Status != "active") {
		cnt, _ := h.db.CountActiveAdmins()
		if cnt <= 1 {
			writeError(w, http.StatusBadRequest, "不能禁用或降权最后一个活跃管理员账号")
			return
		}
	}

	if req.QuotaMB < 1 {
		req.QuotaMB = target.QuotaMB
	}
	if req.MaxRevisions < 1 {
		req.MaxRevisions = target.MaxRevisions
	}
	if err := h.db.UpdateUser(id, req.DisplayName, req.Role, req.Status, req.QuotaMB, req.MaxRevisions); err != nil {
		writeError(w, http.StatusInternalServerError, "更新用户失败")
		return
	}
	if req.Status == "disabled" {
		_ = h.db.RevokeAllUserSessions(id)
		h.hub.DisconnectDevice(id, "")
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_update_user", target.Username, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("role=%s status=%s quota=%dMB", req.Role, req.Status, req.QuotaMB))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type adminResetPasswordRequest struct {
	NewClientSalt  string `json:"new_client_salt"`
	NewKDFIter     int    `json:"new_kdf_iterations"`
	NewAuthKey     string `json:"new_auth_key"`
	ConfirmAuthKey string `json:"confirm_auth_key"`
}

func (h *Handler) AdminResetUserPassword(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	var req adminResetPasswordRequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	if req.NewClientSalt == "" || req.NewAuthKey == "" || req.ConfirmAuthKey == "" {
		writeError(w, http.StatusBadRequest, "请填写新密码及确认新密码")
		return
	}
	if req.NewAuthKey != req.ConfirmAuthKey {
		writeError(w, http.StatusBadRequest, "两次输入的新密码不一致")
		return
	}
	target, err := h.db.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	hash, err := crypto.HashAuthKey(req.NewAuthKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码哈希计算失败")
		return
	}
	iter := req.NewKDFIter
	if iter < 10000 {
		iter = crypto.DefaultKDFIterations
	}
	if err := h.db.UpdateUserAuth(id, req.NewClientSalt, iter, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "重置密码失败")
		return
	}
	_ = h.db.RevokeAllUserSessions(id)
	h.hub.DisconnectDevice(id, "")
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_reset_password", target.Username, h.auth.ClientIP(r), claims.DeviceID, "password reset & sessions revoked")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) AdminKickUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	target, err := h.db.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	_ = h.db.RevokeAllUserSessions(id)
	h.hub.DisconnectDevice(id, "")
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_kick_user", target.Username, h.auth.ClientIP(r), claims.DeviceID, "all sessions revoked")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) AdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	if id == claims.UserID {
		writeError(w, http.StatusBadRequest, "不能删除当前登录的管理员账号")
		return
	}
	target, err := h.db.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if target.Role == "admin" && target.Status == "active" {
		cnt, _ := h.db.CountActiveAdmins()
		if cnt <= 1 {
			writeError(w, http.StatusBadRequest, "不能删除最后一个活跃管理员账号")
			return
		}
	}
	h.hub.DisconnectDevice(id, "")
	if err := h.db.DeleteUser(id); err != nil {
		writeError(w, http.StatusInternalServerError, "删除用户失败")
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_delete_user", target.Username, h.auth.ClientIP(r), claims.DeviceID, "user & encrypted revisions deleted")
	h.log.Warn("管理员删除账号: admin=%s deleted=%s", claims.Username, target.Username)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// AdminPurgeUserRevisions 清理指定用户的历史旧快照，仅保留最新 1 份，快速释放空间。
func (h *Handler) AdminPurgeUserRevisions(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	target, err := h.db.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	deleted, freed, err := h.db.PurgeOldRevisions(id, 1)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "清理历史快照失败")
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_purge_revisions", target.Username, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("deleted=%d size=%d", deleted, freed))
	h.log.Info("管理员清理用户历史快照: admin=%s target=%s deleted=%d freed=%dB", claims.Username, target.Username, deleted, freed)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"deleted":     deleted,
		"freed_bytes": freed,
	})
}

type adminBatchUsersRequest struct {
	UserIDs      []string `json:"user_ids"`
	Action       string   `json:"action"` // "disable" | "enable" | "set_quota" | "purge_revisions"
	QuotaMB      int64    `json:"quota_mb"`
	MaxRevisions int      `json:"max_revisions"`
}

// AdminBatchUsers 批量管理多个用户（禁用/启用/调整配额与版本数/清理旧快照），自动保护管理员自身。
func (h *Handler) AdminBatchUsers(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req adminBatchUsersRequest
	if err := decodeJSON(w, r, 64*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	if len(req.UserIDs) == 0 || len(req.UserIDs) > 200 {
		writeError(w, http.StatusBadRequest, "请选择 1~200 个目标账号")
		return
	}

	affected := 0
	skipped := 0
	var totalFreed int64
	for _, id := range req.UserIDs {
		u, err := h.db.GetUserByID(strings.TrimSpace(id))
		if err != nil {
			skipped++
			continue
		}
		switch req.Action {
		case "disable":
			if u.ID == claims.UserID || u.Role == "admin" {
				skipped++
				continue
			}
			if err := h.db.UpdateUser(u.ID, u.DisplayName, u.Role, "disabled", u.QuotaMB, u.MaxRevisions); err == nil {
				_ = h.db.RevokeAllUserSessions(u.ID)
				h.hub.DisconnectDevice(u.ID, "")
				affected++
			}
		case "enable":
			if err := h.db.UpdateUser(u.ID, u.DisplayName, u.Role, "active", u.QuotaMB, u.MaxRevisions); err == nil {
				affected++
			}
		case "set_quota":
			q := req.QuotaMB
			if q < 1 {
				q = u.QuotaMB
			}
			rev := req.MaxRevisions
			if rev < 1 {
				rev = u.MaxRevisions
			}
			if err := h.db.UpdateUser(u.ID, u.DisplayName, u.Role, u.Status, q, rev); err == nil {
				affected++
			}
		case "purge_revisions":
			if _, freed, err := h.db.PurgeOldRevisions(u.ID, 1); err == nil {
				totalFreed += freed
				affected++
			}
		default:
			writeError(w, http.StatusBadRequest, "不支持的批量操作类型")
			return
		}
	}

	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_batch_users", req.Action, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("affected=%d skipped=%d size=%d", affected, skipped, totalFreed))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"affected":    affected,
		"skipped":     skipped,
		"freed_bytes": totalFreed,
	})
}

// ── 注册策略与邀请码管理 ────────────────────────────────────────────────────

func (h *Handler) AdminGetRegistration(w http.ResponseWriter, r *http.Request) {
	policy := h.db.GetRegistrationPolicy()
	invites, err := h.db.ListInviteCodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取邀请码失败")
		return
	}
	totalUsers, _ := h.db.CountAllUsers()
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":      policy,
		"invites":     invites,
		"total_users": totalUsers,
	})
}

func (h *Handler) AdminUpdateRegistration(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req db.RegistrationPolicy
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	switch req.Mode {
	case "open", "invite", "closed":
	default:
		writeError(w, http.StatusBadRequest, "注册模式仅支持 open / invite / closed")
		return
	}
	if req.DefaultQuotaMB < 1 || req.DefaultQuotaMB > 10240 {
		writeError(w, http.StatusBadRequest, "默认配额需在 1 ~ 10240 MB 之间")
		return
	}
	if req.DefaultMaxRevisions < 1 || req.DefaultMaxRevisions > 200 {
		writeError(w, http.StatusBadRequest, "默认保留版本数需在 1 ~ 200 之间")
		return
	}
	if req.MaxUsers < 0 {
		req.MaxUsers = 0
	}
	if err := h.db.SaveRegistrationPolicy(req); err != nil {
		writeError(w, http.StatusInternalServerError, "保存注册策略失败")
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_update_registration", req.Mode, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("quota=%dMB max_users=%d captcha=%t", req.DefaultQuotaMB, req.MaxUsers, req.RequireCaptcha))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": h.db.GetRegistrationPolicy()})
}

type adminCreateInviteRequest struct {
	Code      string  `json:"code"`
	Note      string  `json:"note"`
	MaxUses   int     `json:"max_uses"`
	QuotaMB   int64   `json:"quota_mb"`
	ExpiresAt *string `json:"expires_at"`
}

func (h *Handler) AdminListInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := h.db.ListInviteCodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取邀请码失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": invites})
}

func (h *Handler) AdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req adminCreateInviteRequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	inv, err := h.db.CreateInviteCode(req.Code, req.Note, claims.Username, req.MaxUses, req.QuotaMB, req.ExpiresAt)
	if errors.Is(err, db.ErrAlreadyExists) {
		writeError(w, http.StatusConflict, "该邀请码已存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成邀请码失败")
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_create_invite", inv.Code, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("max_uses=%d quota=%dMB", inv.MaxUses, inv.QuotaMB))
	writeJSON(w, http.StatusCreated, map[string]any{"invite": inv})
}

func (h *Handler) AdminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	code := strings.TrimSpace(r.PathValue("code"))
	if err := h.db.DeleteInviteCode(code); errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusNotFound, "邀请码不存在")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "删除邀请码失败")
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_delete_invite", code, h.auth.ClientIP(r), claims.DeviceID, "invite code deleted")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) AdminListDevices(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.URL.Query().Get("user_id"))
	devs, err := h.db.ListDevices(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取设备列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": devs})
}

func (h *Handler) AdminRevokeDevice(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	userID := strings.TrimSpace(r.PathValue("userID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if userID == "" || deviceID == "" {
		writeError(w, http.StatusBadRequest, "缺少用户或设备参数")
		return
	}
	if err := h.db.RevokeDevice(userID, deviceID); err != nil {
		writeError(w, http.StatusInternalServerError, "强制下线失败")
		return
	}
	h.hub.DisconnectDevice(userID, deviceID)
	h.db.AddAuditLog(claims.UserID, claims.Username, "admin_revoke_device", deviceID, h.auth.ClientIP(r), claims.DeviceID, "target_user="+userID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) AdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	page, pageSize := parsePagination(r)
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	userID := strings.TrimSpace(r.URL.Query().Get("user_id"))
	action := strings.TrimSpace(r.URL.Query().Get("action"))
	items, total, err := h.db.ListAuditLogs(userID, action, search, page, pageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询审计日志失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (h *Handler) AdminSystemLogs(w http.ResponseWriter, r *http.Request) {
	entries := h.log.RecentReversed(300)
	writeJSON(w, http.StatusOK, map[string]any{"items": entries})
}

// ── 备份与还原 ────────────────────────────────────────────────────────────────

func (h *Handler) AdminListBackups(w http.ResponseWriter, r *http.Request) {
	items, err := h.backups.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取备份列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) AdminCreateBackup(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	info, err := h.backups.Create("manual", "created via admin web console")
	if err != nil {
		h.log.Error("创建备份失败: %v", err)
		writeError(w, http.StatusInternalServerError, "创建备份失败: "+err.Error())
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "backup_create", info.Filename, h.auth.ClientIP(r), claims.DeviceID, fmt.Sprintf("size=%d", info.Size))
	h.log.Info("创建系统备份成功: file=%s size=%d", info.Filename, info.Size)
	writeJSON(w, http.StatusOK, map[string]any{"backup": info})
}

func (h *Handler) AdminDownloadBackup(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	fullPath, err := h.backups.ResolveSafePath(name)
	if err != nil {
		writeError(w, http.StatusNotFound, "备份文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(fullPath)))
	http.ServeFile(w, r, fullPath)
}

func (h *Handler) AdminRestoreBackup(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	name := strings.TrimSpace(r.PathValue("name"))
	guard, err := h.backups.RestoreFromSnapshot(name)
	if err != nil {
		h.log.Error("还原快照失败: file=%s err=%v", name, err)
		writeError(w, http.StatusBadRequest, "还原失败（已保持现网数据不变）: "+err.Error())
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "backup_restore", name, h.auth.ClientIP(r), claims.DeviceID, "guard="+guard.Filename)
	h.log.Warn("管理员已还原快照: file=%s guard=%s", name, guard.Filename)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"guard_snapshot": guard,
	})
}

func (h *Handler) AdminUploadRestoreBackup(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 205*1024*1024)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "解析上传文件失败: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "请选择 .tar.gz 备份文件")
		return
	}
	defer file.Close()

	if !strings.HasSuffix(strings.ToLower(header.Filename), ".tar.gz") {
		writeError(w, http.StatusBadRequest, "仅支持 .tar.gz 格式备份归档")
		return
	}

	guard, err := h.backups.RestoreFromUpload(file)
	if err != nil {
		h.log.Error("上传还原备份失败: file=%s err=%v", header.Filename, err)
		writeError(w, http.StatusBadRequest, "校验或还原失败（现网数据未改动）: "+err.Error())
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "backup_upload_restore", header.Filename, h.auth.ClientIP(r), claims.DeviceID, "guard="+guard.Filename)
	h.log.Warn("管理员已通过上传文件还原备份: file=%s guard=%s", header.Filename, guard.Filename)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"guard_snapshot": guard,
	})
}

func (h *Handler) AdminDeleteBackup(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	name := strings.TrimSpace(r.PathValue("name"))
	if err := h.backups.Delete(name); err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "备份文件不存在")
			return
		}
		writeError(w, http.StatusBadRequest, "删除备份失败: "+err.Error())
		return
	}
	h.db.AddAuditLog(claims.UserID, claims.Username, "backup_delete", name, h.auth.ClientIP(r), claims.DeviceID, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) AdminGetBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if h.backupSched == nil {
		writeError(w, http.StatusServiceUnavailable, "自动备份调度器未初始化")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": h.backupSched.GetConfig()})
}

func (h *Handler) AdminUpdateBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if h.backupSched == nil {
		writeError(w, http.StatusServiceUnavailable, "自动备份调度器未初始化")
		return
	}
	claims := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Enabled    bool   `json:"enabled"`
		Cron       string `json:"cron"`
		RetainDays int    `json:"retain_days"`
	}
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	cfg, err := h.backupSched.UpdateConfig(req.Enabled, req.Cron, req.RetainDays)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.db.AddAuditLog(
		claims.UserID,
		claims.Username,
		"backup_schedule_update",
		cfg.Cron,
		h.auth.ClientIP(r),
		claims.DeviceID,
		fmt.Sprintf("enabled=%v retain_days=%d", cfg.Enabled, cfg.RetainDays),
	)
	writeJSON(w, http.StatusOK, map[string]any{"schedule": cfg})
}
